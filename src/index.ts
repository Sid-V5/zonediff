import Resolver from '@forge/resolver';
import {
  DEMO_SCENARIOS,
  FRAMEWORK_PACKS,
  HOSPITAL_BASELINE_RULES,
  HOSPITAL_HIPAA_ZONES,
  SAMPLE_AWS_PCI_SG_JSON,
  SAMPLE_PALO_ALTO_CSV,
  SAMPLE_TERRAFORM_OT_PLAN_JSON,
  buildCabProofMarkdown,
  detectAndParseNetworkConfig,
  evaluateSegmentation,
  type CabWaiver,
  type EvaluationResult,
  type NetworkRule,
  type RegulatoryFrameworkId,
  type RfcRecord,
  type SecurityZone,
} from '../packages/core/src/index';
import {
  attachMarkdownProofToIssue,
  createJiraIssue,
  fetchAttachmentText,
  getCurrentUser,
  getIssueMeta,
  getProjectMeta,
  getSiteOrigin,
  resolveUserDisplayNames,
} from './jira';
import {
  getActiveTwgConnection,
  getRfcRecord,
  insertWaiver,
  listProjectRfcs,
  upsertRfcRecord,
} from './store';
import {
  fetchTeamworkGraphContext,
  handleConnectorLifecycleEvent,
  syncRfcsToTeamworkGraphConnector,
  type TwgSyncSummary,
} from './twg';
import { runCabWorkflowValidator, type WorkflowValidatorEvent } from './validator';

interface ResolverContext {
  cloudId?: string;
  extension?: {
    issue?: { key?: string; id?: string };
    project?: { key?: string; id?: string };
  };
}

function mergeZones(primary: SecurityZone[], incoming: SecurityZone[]): SecurityZone[] {
  const map = new Map<string, SecurityZone>();
  for (const z of primary) {
    map.set(z.id, { ...z, cidrs: [...z.cidrs] });
  }
  for (const z of incoming) {
    const existing = map.get(z.id);
    if (!existing) {
      map.set(z.id, { ...z, cidrs: [...z.cidrs] });
    } else {
      for (const c of z.cidrs) {
        if (!existing.cidrs.includes(c)) existing.cidrs.push(c);
      }
    }
  }
  return Array.from(map.values());
}

function evaluateRfcWithSiblings(
  rfc: RfcRecord,
  siblings: RfcRecord[]
): {
  mergedZones: SecurityZone[];
  concurrentRules: NetworkRule[];
  concurrentRfcKeys: string[];
  evaluation: EvaluationResult;
} {
  let mergedZones = [...rfc.zones];
  const concurrentRules: NetworkRule[] = [];
  const concurrentRfcKeys: string[] = [];

  for (const sib of siblings) {
    if (sib.issueKey === rfc.issueKey) continue;
    concurrentRfcKeys.push(sib.issueKey);
    mergedZones = mergeZones(mergedZones, sib.zones);
    for (const rule of sib.proposedRules) {
      concurrentRules.push({
        ...rule,
        origin: 'CONCURRENT_RFC',
        rfcIssueKey: sib.issueKey,
        ownerTeam: rule.ownerTeam ?? sib.ownerTeam,
      });
    }
  }

  const evaluation = evaluateSegmentation({
    framework: rfc.framework,
    zones: mergedZones,
    baselineRules: rfc.baselineRules,
    proposedRules: rfc.proposedRules,
    concurrentRules,
    unknownReferences: rfc.unknownReferences,
    waivers: rfc.waivers,
  });

  return { mergedZones, concurrentRules, concurrentRfcKeys, evaluation };
}

async function getCurrentTwgSyncStatus(): Promise<TwgSyncSummary> {
  const conn = await getActiveTwgConnection();
  if (!conn || conn.status !== 'CONNECTED') {
    return {
      connectionStatus: 'AWAITING_ADMIN_CONNECTION',
      objectsSynced: 0,
      message:
        'Connector ready. Enable in Atlassian Administration -> Apps -> Sites -> Connected apps -> ZoneDiff -> Connections to index proofs into Rovo Search.',
    };
  }
  return {
    connectionStatus: 'CONNECTED',
    connectionId: conn.connectionId,
    lastSyncAt: conn.lastSyncAt,
    objectsSynced: conn.objectsSynced,
    message: `Connected (${conn.objectsSynced} object(s) indexed in Teamwork Graph).`,
  };
}

const resolver = new Resolver();

resolver.define('getIssueState', async (req) => {
  const ctx = req.context as ResolverContext;
  const issueKey = (req.payload?.issueKey as string | undefined) ?? ctx.extension?.issue?.key;
  if (!issueKey) {
    throw new Error('No Jira issue key in resolver context.');
  }

  const [meta, rfc, siteOrigin, twgSync] = await Promise.all([
    getIssueMeta(issueKey),
    getRfcRecord(issueKey),
    getSiteOrigin(),
    getCurrentTwgSyncStatus(),
  ]);

  const [projectRfcs, twgContext] = await Promise.all([
    listProjectRfcs(meta.projectKey),
    fetchTeamworkGraphContext({
      cloudId: ctx.cloudId,
      projectKey: meta.projectKey,
      projectId: meta.projectId,
      issueId: meta.id,
    }),
  ]);

  if (!rfc) {
    return {
      registered: false,
      issue: meta,
      siteOrigin,
      projectRfcCount: projectRfcs.length,
      frameworks: Object.values(FRAMEWORK_PACKS),
      twgContext,
      twgSync,
    };
  }

  const { mergedZones, concurrentRules, concurrentRfcKeys, evaluation } = evaluateRfcWithSiblings(
    rfc,
    projectRfcs
  );

  // Keep persisted verdict fresh if concurrent RFCs changed
  if (rfc.lastVerdict !== evaluation.verdict || rfc.lastProofDigest !== evaluation.proofDigestSha256) {
    const updated: RfcRecord = {
      ...rfc,
      lastVerdict: evaluation.verdict,
      lastProofDigest: evaluation.proofDigestSha256,
      updatedAt: new Date().toISOString(),
    };
    await upsertRfcRecord(updated, {
      findingCount: evaluation.findings.length,
      unknownCount: evaluation.unknownReferences.length,
      topReason: evaluation.findings[0]?.title ?? '',
    });
  }

  // Resolve Jira display names dynamically at read time without storing personal names in Forge SQL
  const hydratedWaivers = await (async () => {
    if (rfc.waivers.length === 0) return rfc.waivers;
    const names = await resolveUserDisplayNames(rfc.waivers.map((w) => w.approverAccountId));
    return rfc.waivers.map((w) => ({
      ...w,
      approverName: names.get(w.approverAccountId) ?? `Jira User (${w.approverAccountId.slice(0, 8)})`,
    }));
  })();

  return {
    registered: true,
    issue: meta,
    siteOrigin,
    rfc: { ...rfc, zones: mergedZones, waivers: hydratedWaivers },
    concurrentRules,
    concurrentRfcKeys,
    concurrentRfcs: projectRfcs
      .filter((s) => s.issueKey !== rfc.issueKey)
      .map((s) => ({
        issueKey: s.issueKey,
        title: s.title,
        ownerTeam: s.ownerTeam,
        framework: s.framework,
        ruleCount: s.proposedRules.filter((r) => r.enabled !== false).length,
        lastVerdict: s.lastVerdict,
      })),
    evaluation,
    frameworks: Object.values(FRAMEWORK_PACKS),
    twgContext,
    twgSync,
  };
});

resolver.define('getProjectState', async (req) => {
  const ctx = req.context as ResolverContext;
  const projectKey = (req.payload?.projectKey as string | undefined) ?? ctx.extension?.project?.key;
  if (!projectKey) {
    throw new Error('No Jira project key in resolver context.');
  }

  const [project, rfcs, siteOrigin, twgSync] = await Promise.all([
    getProjectMeta(projectKey),
    listProjectRfcs(projectKey),
    getSiteOrigin(),
    getCurrentTwgSyncStatus(),
  ]);

  const twgContext = await fetchTeamworkGraphContext({
    cloudId: ctx.cloudId,
    projectKey: project.key,
    projectId: project.id,
  });

  const evaluatedRfcs = rfcs.map((rfc) => {
    const { evaluation, concurrentRfcKeys } = evaluateRfcWithSiblings(rfc, rfcs);
    return {
      issueKey: rfc.issueKey,
      title: rfc.title,
      ownerTeam: rfc.ownerTeam,
      framework: rfc.framework,
      sourceFormat: rfc.sourceFormat,
      sourceLabel: rfc.sourceLabel,
      ruleCount: rfc.proposedRules.filter((r) => r.enabled !== false).length,
      verdict: evaluation.verdict,
      findingCount: evaluation.findings.length,
      compositionalCount: evaluation.findings.filter((f) => f.isCompositional).length,
      anomalyCount: evaluation.anomalies.length,
      unknownCount: evaluation.unknownReferences.length,
      proofDigest: evaluation.proofDigestSha256,
      concurrentRfcKeys,
      twgSyncedAt: rfc.twgSyncedAt,
      updatedAt: rfc.updatedAt,
      topFinding: evaluation.findings[0]?.title ?? null,
    };
  });

  // Collect distinct cross-RFC compositional pairs across the project
  const compositionalCollisions: Array<{
    rfcKeys: string[];
    controlCode: string;
    title: string;
    pathNames: string;
  }> = [];
  const seenPairs = new Set<string>();
  for (const rfc of rfcs) {
    const { evaluation, mergedZones } = evaluateRfcWithSiblings(rfc, rfcs);
    const zoneName = (id: string) => mergedZones.find((z) => z.id === id)?.name ?? id;
    for (const f of evaluation.findings) {
      if (!f.isCompositional) continue;
      const key = `${f.involvedRfcKeys.slice().sort().join('+')}::${f.controlCode}::${f.pathZoneIds.join('>')}`;
      if (seenPairs.has(key)) continue;
      seenPairs.add(key);
      compositionalCollisions.push({
        rfcKeys: f.involvedRfcKeys.slice().sort(),
        controlCode: f.controlCode,
        title: f.title,
        pathNames: f.pathZoneIds.map(zoneName).join(' -> '),
      });
    }
  }

  return {
    project,
    siteOrigin,
    rfcs: evaluatedRfcs,
    compositionalCollisions,
    frameworks: Object.values(FRAMEWORK_PACKS),
    twgContext,
    twgSync,
  };
});

async function refreshAndSyncProjectRfcs(
  projectKey: string,
  primaryRfc: RfcRecord
): Promise<{ primaryEval: EvaluationResult; syncRes: TwgSyncSummary }> {
  const siblings = await listProjectRfcs(projectKey);
  const allProjectRfcs = [
    primaryRfc,
    ...siblings.filter((s) => s.issueKey !== primaryRfc.issueKey),
  ];
  const nowIso = new Date().toISOString();
  const syncPayloads: Array<{
    rfc: RfcRecord;
    evaluation: EvaluationResult;
    concurrentRfcKeys: string[];
  }> = [];

  let primaryEval: EvaluationResult | null = null;

  for (const rfc of allProjectRfcs) {
    const { evaluation, concurrentRfcKeys } = evaluateRfcWithSiblings(rfc, allProjectRfcs);
    if (rfc.issueKey === primaryRfc.issueKey) {
      primaryEval = evaluation;
    }
    const changed =
      rfc.issueKey === primaryRfc.issueKey ||
      rfc.lastVerdict !== evaluation.verdict ||
      rfc.lastProofDigest !== evaluation.proofDigestSha256;

    if (changed) {
      rfc.lastVerdict = evaluation.verdict;
      rfc.lastProofDigest = evaluation.proofDigestSha256;
      rfc.updatedAt = nowIso;
      await upsertRfcRecord(rfc, {
        findingCount: evaluation.findings.length,
        unknownCount: evaluation.unknownReferences.length,
        topReason: evaluation.findings[0]?.title ?? '',
      });
    }
    syncPayloads.push({ rfc, evaluation, concurrentRfcKeys });
  }

  const syncRes = await syncRfcsToTeamworkGraphConnector(syncPayloads);
  if (syncRes.connectionStatus === 'CONNECTED' && (syncRes.acceptedCount ?? 0) > 0) {
    for (const item of syncPayloads) {
      item.rfc.twgSyncedAt = syncRes.lastSyncAt;
      item.rfc.twgObjectId = `zonediff-rfc-${item.rfc.issueKey}`;
      await upsertRfcRecord(item.rfc, {
        findingCount: item.evaluation.findings.length,
        unknownCount: item.evaluation.unknownReferences.length,
        topReason: item.evaluation.findings[0]?.title ?? '',
      });
    }
  }

  return { primaryEval: primaryEval!, syncRes };
}

resolver.define('importConfig', async (req) => {
  const ctx = req.context as ResolverContext;
  const issueKey = (req.payload?.issueKey as string | undefined) ?? ctx.extension?.issue?.key;
  if (!issueKey) throw new Error('Missing issueKey.');

  const rawText = String(req.payload?.rawText ?? '');
  const sourceLabel = String(req.payload?.sourceLabel ?? 'uploaded-config.json');
  const framework = (req.payload?.framework as RegulatoryFrameworkId | undefined) ?? 'HIPAA_CLINICAL';
  const ownerTeam = String(req.payload?.ownerTeam ?? 'Network Security');
  const attachmentId = req.payload?.attachmentId as string | undefined;

  const meta = await getIssueMeta(issueKey);
  const existing = await getRfcRecord(issueKey);
  const siblings = await listProjectRfcs(meta.projectKey);

  let content = rawText;
  let finalLabel = sourceLabel;
  if (attachmentId) {
    content = await fetchAttachmentText(attachmentId);
    const att = meta.attachments.find((a) => a.id === attachmentId);
    if (att) finalLabel = att.filename;
  }

  const baseZones =
    existing?.zones && existing.zones.length > 0
      ? existing.zones
      : siblings[0]?.zones ?? [];
  const parsed = detectAndParseNetworkConfig(content, finalLabel, baseZones, 'PROPOSED_RFC', issueKey);

  const baselineRules = existing?.baselineRules ?? (framework === 'HIPAA_CLINICAL' ? HOSPITAL_BASELINE_RULES : []);
  const nowIso = new Date().toISOString();

  const draftRfc: RfcRecord = {
    issueKey,
    projectKey: meta.projectKey,
    title: meta.summary,
    ownerTeam,
    framework,
    sourceFormat: parsed.format,
    sourceLabel: parsed.sourceLabel,
    zones: parsed.zones,
    baselineRules,
    proposedRules: parsed.rules.map((r) => ({ ...r, rfcIssueKey: issueKey, origin: 'PROPOSED_RFC' })),
    unknownReferences: parsed.unknownReferences,
    waivers: existing?.waivers ?? [],
    lastVerdict: 'VERIFIED_SAFE',
    lastProofDigest: '',
    updatedAt: nowIso,
  };

  const { primaryEval, syncRes } = await refreshAndSyncProjectRfcs(meta.projectKey, draftRfc);
  return { ok: true, parseNotes: parsed.parseNotes, verdict: primaryEval.verdict, syncRes };
});

resolver.define('loadSingleIssuePreset', async (req) => {
  const ctx = req.context as ResolverContext;
  const issueKey = (req.payload?.issueKey as string | undefined) ?? ctx.extension?.issue?.key;
  const preset = String(req.payload?.preset ?? 'hipaa_compositional');
  if (!issueKey) throw new Error('Missing issueKey.');

  const meta = await getIssueMeta(issueKey);
  const siblings = await listProjectRfcs(meta.projectKey);
  const nowIso = new Date().toISOString();

  let draftRfc: RfcRecord;

  if (preset === 'aws_pci') {
    const parsed = detectAndParseNetworkConfig(
      SAMPLE_AWS_PCI_SG_JSON,
      'meridian-pci-sg.json',
      [],
      'PROPOSED_RFC',
      issueKey
    );
    draftRfc = {
      issueKey,
      projectKey: meta.projectKey,
      title: meta.summary,
      ownerTeam: 'Payments Infrastructure',
      framework: 'PCI_DSS_CDE',
      sourceFormat: 'aws_sg_json',
      sourceLabel: 'meridian-pci-sg.json',
      zones: parsed.zones,
      baselineRules: [],
      proposedRules: parsed.rules,
      unknownReferences: parsed.unknownReferences,
      waivers: [],
      lastVerdict: 'BLOCKED',
      lastProofDigest: '',
      updatedAt: nowIso,
    };
  } else if (preset === 'terraform_ot') {
    const parsed = detectAndParseNetworkConfig(
      SAMPLE_TERRAFORM_OT_PLAN_JSON,
      'cascade-grid-tfplan.json',
      [],
      'PROPOSED_RFC',
      issueKey
    );
    draftRfc = {
      issueKey,
      projectKey: meta.projectKey,
      title: meta.summary,
      ownerTeam: 'Grid Control Engineering',
      framework: 'PURDUE_OT',
      sourceFormat: 'terraform_plan_json',
      sourceLabel: 'cascade-grid-tfplan.json',
      zones: parsed.zones,
      baselineRules: [],
      proposedRules: parsed.rules,
      unknownReferences: parsed.unknownReferences,
      waivers: [],
      lastVerdict: 'BLOCKED',
      lastProofDigest: '',
      updatedAt: nowIso,
    };
  } else if (preset === 'palo_alto_csv') {
    const parsed = detectAndParseNetworkConfig(
      SAMPLE_PALO_ALTO_CSV,
      'palo-alto-change.csv',
      HOSPITAL_HIPAA_ZONES,
      'PROPOSED_RFC',
      issueKey
    );
    draftRfc = {
      issueKey,
      projectKey: meta.projectKey,
      title: meta.summary,
      ownerTeam: 'Firewall Operations',
      framework: 'HIPAA_CLINICAL',
      sourceFormat: 'firewall_csv',
      sourceLabel: 'palo-alto-change.csv',
      zones: parsed.zones,
      baselineRules: [],
      proposedRules: parsed.rules,
      unknownReferences: parsed.unknownReferences,
      waivers: [],
      lastVerdict: 'VERIFIED_SAFE',
      lastProofDigest: '',
      updatedAt: nowIso,
    };
  } else {
    // HIPAA compositional scenario on this issue (auto-includes Partner DMZ -> Bastion as concurrent baseline if no sibling exists)
    const scenario = DEMO_SCENARIOS[0];
    const hasSiblingA = siblings.some(
      (s) => s.issueKey !== issueKey && s.proposedRules.some((r) => r.id === 'rfc-a-dmz-bastion')
    );
    const baseline = hasSiblingA
      ? HOSPITAL_BASELINE_RULES
      : [
          ...HOSPITAL_BASELINE_RULES,
          {
            ...scenario.rfcs[0].proposedRules[0],
            origin: 'CONCURRENT_RFC' as const,
            rfcIssueKey: `${meta.projectKey}-PRIOR`,
          },
        ];
    draftRfc = {
      issueKey,
      projectKey: meta.projectKey,
      title: meta.summary,
      ownerTeam: 'Clinical Data Platform',
      framework: 'HIPAA_CLINICAL',
      sourceFormat: 'zonediff_json',
      sourceLabel: 'northstar-billing-etl-rfc.json',
      zones: HOSPITAL_HIPAA_ZONES,
      baselineRules: baseline,
      proposedRules: scenario.rfcs[1].proposedRules.map((r) => ({
        ...r,
        rfcIssueKey: issueKey,
        origin: 'PROPOSED_RFC',
      })),
      unknownReferences: [],
      waivers: [],
      lastVerdict: 'BLOCKED',
      lastProofDigest: '',
      updatedAt: nowIso,
    };
  }

  const { primaryEval, syncRes } = await refreshAndSyncProjectRfcs(meta.projectKey, draftRfc);
  return { ok: true, verdict: primaryEval.verdict, syncRes };
});

resolver.define('saveRulesPatch', async (req) => {
  const ctx = req.context as ResolverContext;
  const issueKey = (req.payload?.issueKey as string | undefined) ?? ctx.extension?.issue?.key;
  if (!issueKey) throw new Error('Missing issueKey.');

  const rfc = await getRfcRecord(issueKey);
  if (!rfc) throw new Error(`RFC ${issueKey} is not registered in ZoneDiff.`);

  const proposedRules = req.payload?.proposedRules as NetworkRule[];
  const framework = (req.payload?.framework as RegulatoryFrameworkId | undefined) ?? rfc.framework;

  const updated: RfcRecord = {
    ...rfc,
    framework,
    proposedRules: proposedRules.map((r) => ({ ...r, rfcIssueKey: issueKey, origin: 'PROPOSED_RFC' })),
    updatedAt: new Date().toISOString(),
  };

  const { primaryEval, syncRes } = await refreshAndSyncProjectRfcs(rfc.projectKey, updated);
  return { ok: true, verdict: primaryEval.verdict, proofDigest: primaryEval.proofDigestSha256, syncRes };
});

resolver.define('recordWaiver', async (req) => {
  const ctx = req.context as ResolverContext;
  const issueKey = (req.payload?.issueKey as string | undefined) ?? ctx.extension?.issue?.key;
  const findingId = String(req.payload?.findingId ?? '');
  const rationale = String(req.payload?.rationale ?? '').trim();
  const daysValid = Math.max(1, Math.min(90, Number(req.payload?.daysValid ?? 14)));

  if (!issueKey || !findingId || rationale.length < 10) {
    throw new Error('Provide findingId and a CAB rationale of at least 10 characters.');
  }

  const [rfc, user] = await Promise.all([getRfcRecord(issueKey), getCurrentUser()]);
  if (!rfc) throw new Error(`RFC ${issueKey} not found.`);

  const siblings = await listProjectRfcs(rfc.projectKey);
  const { evaluation } = evaluateRfcWithSiblings(rfc, siblings);
  const now = new Date();
  const expires = new Date(now.getTime() + daysValid * 86400 * 1000);

  const waiver: CabWaiver = {
    id: `wav-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    issueKey,
    findingId,
    approverAccountId: user.accountId,
    approverName: user.displayName,
    rationale,
    createdAt: now.toISOString(),
    expiresAt: expires.toISOString(),
    proofDigestAtWaiver: evaluation.proofDigestSha256,
  };

  await insertWaiver(waiver);

  const refreshed = await getRfcRecord(issueKey);
  let syncRes: TwgSyncSummary | undefined;
  if (refreshed) {
    const res = await refreshAndSyncProjectRfcs(refreshed.projectKey, refreshed);
    syncRes = res.syncRes;
  }

  return { ok: true, waiver, syncRes };
});

resolver.define('attachProof', async (req) => {
  const ctx = req.context as ResolverContext;
  const issueKey = (req.payload?.issueKey as string | undefined) ?? ctx.extension?.issue?.key;
  if (!issueKey) throw new Error('Missing issueKey.');

  const rfc = await getRfcRecord(issueKey);
  if (!rfc) throw new Error(`RFC ${issueKey} not registered.`);
  const siblings = await listProjectRfcs(rfc.projectKey);
  const { evaluation, mergedZones, concurrentRfcKeys } = evaluateRfcWithSiblings(rfc, siblings);

  const names = await resolveUserDisplayNames(rfc.waivers.map((w) => w.approverAccountId));
  const hydratedWaivers = rfc.waivers.map((w) => ({
    ...w,
    approverName: names.get(w.approverAccountId) ?? `Jira User (${w.approverAccountId.slice(0, 8)})`,
  }));

  const markdown = buildCabProofMarkdown({
    issueKey: rfc.issueKey,
    issueTitle: rfc.title,
    ownerTeam: rfc.ownerTeam,
    sourceLabel: rfc.sourceLabel,
    zones: mergedZones,
    proposedRules: rfc.proposedRules,
    concurrentRfcKeys,
    evaluation,
    waivers: hydratedWaivers,
  });

  const summaryComment =
    `ZoneDiff CAB Segmentation Proof attached (${evaluation.verdict}).\n` +
    `Regulatory Pack: ${evaluation.framework} | Findings: ${evaluation.findings.length} | Unknown Refs: ${evaluation.unknownReferences.length}\n` +
    `SHA-256 Digest: ${evaluation.proofDigestSha256}`;

  const result = await attachMarkdownProofToIssue(
    issueKey,
    `zonediff-proof-${issueKey}.md`,
    markdown,
    summaryComment
  );

  return { ok: true, ...result, proofDigest: evaluation.proofDigestSha256 };
});

resolver.define('createRemediationTask', async (req) => {
  const ctx = req.context as ResolverContext;
  const issueKey = (req.payload?.issueKey as string | undefined) ?? ctx.extension?.issue?.key;
  const findingTitle = String(req.payload?.findingTitle ?? 'Remediate Network Segmentation Breach');
  const controlCode = String(req.payload?.controlCode ?? 'SEG');
  const remediationHint = String(req.payload?.remediationHint ?? 'Narrow CIDR and re-verify in ZoneDiff.');
  if (!issueKey) throw new Error('Missing issueKey.');

  const meta = await getIssueMeta(issueKey);
  const created = await createJiraIssue({
    projectKey: meta.projectKey,
    parentKey: issueKey,
    summary: `[${controlCode}] ${findingTitle}`,
    description:
      `Remediation task generated by ZoneDiff for ${issueKey}.\n\n` +
      `Control: ${controlCode}\n` +
      `Required Action: ${remediationHint}\n\n` +
      `After applying the narrowed CIDR or DENY rule, return to ${issueKey} and verify the ZoneDiff verdict flips to VERIFIED_SAFE.`,
    labels: ['zonediff-remediation', controlCode.toLowerCase().replace(/[^a-z0-9-]/g, '-')],
  });

  return { ok: true, createdKey: created.key };
});

resolver.define('seedDemoWorkspace', async (req) => {
  const ctx = req.context as ResolverContext;
  const projectKey = (req.payload?.projectKey as string | undefined) ?? ctx.extension?.project?.key;
  if (!projectKey) throw new Error('Missing projectKey.');

  const scenario = DEMO_SCENARIOS[0];
  const createdKeys: string[] = [];
  const createdRfcs: RfcRecord[] = [];
  const nowIso = new Date().toISOString();

  for (const spec of scenario.rfcs) {
    const issue = await createJiraIssue({
      projectKey,
      summary: spec.summary,
      description: spec.description,
      labels: ['zonediff-demo', 'zonediff-cab', 'hipaa'],
    });
    createdKeys.push(issue.key);
    createdRfcs.push({
      issueKey: issue.key,
      projectKey,
      title: spec.summary,
      ownerTeam: spec.ownerTeam,
      framework: scenario.framework,
      sourceFormat: spec.sourceFormat,
      sourceLabel: spec.sourceLabel,
      zones: scenario.zones,
      baselineRules: scenario.baselineRules,
      proposedRules: spec.proposedRules.map((r) => ({
        ...r,
        rfcIssueKey: issue.key,
        origin: 'PROPOSED_RFC',
      })),
      unknownReferences: [],
      waivers: [],
      lastVerdict: 'VERIFIED_SAFE',
      lastProofDigest: '',
      updatedAt: nowIso,
    });
  }

  // Evaluate each RFC with its newly created siblings so cross-RFC compositional breach fires immediately
  const syncPayloads: Array<{
    rfc: RfcRecord;
    evaluation: EvaluationResult;
    concurrentRfcKeys: string[];
  }> = [];

  for (const rfc of createdRfcs) {
    const { evaluation, concurrentRfcKeys } = evaluateRfcWithSiblings(rfc, createdRfcs);
    rfc.lastVerdict = evaluation.verdict;
    rfc.lastProofDigest = evaluation.proofDigestSha256;
    await upsertRfcRecord(rfc, {
      findingCount: evaluation.findings.length,
      unknownCount: evaluation.unknownReferences.length,
      topReason: evaluation.findings[0]?.title ?? '',
    });
    syncPayloads.push({ rfc, evaluation, concurrentRfcKeys });
  }

  const syncRes = await syncRfcsToTeamworkGraphConnector(syncPayloads);
  if (syncRes.connectionStatus === 'CONNECTED' && (syncRes.acceptedCount ?? 0) > 0) {
    for (const item of syncPayloads) {
      item.rfc.twgSyncedAt = syncRes.lastSyncAt;
      item.rfc.twgObjectId = `zonediff-rfc-${item.rfc.issueKey}`;
      await upsertRfcRecord(item.rfc, {
        findingCount: item.evaluation.findings.length,
        unknownCount: item.evaluation.unknownReferences.length,
        topReason: item.evaluation.findings[0]?.title ?? '',
      });
    }
  }
  return {
    ok: true,
    createdKeys,
    breachIssueKey: createdKeys[1] ?? createdKeys[0],
    syncRes,
  };
});

resolver.define('triggerTwgSync', async (req) => {
  const ctx = req.context as ResolverContext;
  const projectKey = (req.payload?.projectKey as string | undefined) ?? ctx.extension?.project?.key;
  if (!projectKey) throw new Error('Missing projectKey.');

  const rfcs = await listProjectRfcs(projectKey);
  const payloads = rfcs.map((rfc) => {
    const { evaluation, concurrentRfcKeys } = evaluateRfcWithSiblings(rfc, rfcs);
    return { rfc, evaluation, concurrentRfcKeys };
  });
  const syncRes = await syncRfcsToTeamworkGraphConnector(payloads);

  if (syncRes.connectionStatus === 'CONNECTED' && (syncRes.acceptedCount ?? 0) > 0) {
    for (const p of payloads) {
      p.rfc.twgSyncedAt = syncRes.lastSyncAt;
      p.rfc.twgObjectId = `zonediff-rfc-${p.rfc.issueKey}`;
      await upsertRfcRecord(p.rfc, {
        findingCount: p.evaluation.findings.length,
        unknownCount: p.evaluation.unknownReferences.length,
        topReason: p.evaluation.findings[0]?.title ?? '',
      });
    }
  }
  return syncRes;
});

export const handler = resolver.getDefinitions();

export async function validateCabTransition(event: WorkflowValidatorEvent) {
  return runCabWorkflowValidator(event);
}

export async function onConnectionChange(event: {
  action?: string;
  eventType?: string;
  connectionId?: string;
  connection?: { id?: string };
}) {
  return handleConnectorLifecycleEvent(event);
}
