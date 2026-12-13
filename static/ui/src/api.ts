import {
  DEMO_SCENARIOS,
  FRAMEWORK_PACKS,
  HOSPITAL_BASELINE_RULES,
  HOSPITAL_HIPAA_ZONES,
  SAMPLE_AWS_PCI_SG_JSON,
  SAMPLE_PALO_ALTO_CSV,
  SAMPLE_TERRAFORM_OT_PLAN_JSON,
  detectAndParseNetworkConfig,
  evaluateSegmentation,
  type CabWaiver,
  type EvaluationResult,
  type NetworkRule,
  type RegulatoryFrameworkId,
  type RfcRecord,
} from '../../../packages/core/src/index';

type ForgeBridgeModule = typeof import('@forge/bridge');
let cachedBridge: ForgeBridgeModule | null = null;

async function getForgeBridge(): Promise<ForgeBridgeModule> {
  if (!cachedBridge) {
    cachedBridge = await import('@forge/bridge');
  }
  return cachedBridge;
}

export interface IssueMeta {
  id: string;
  key: string;
  summary: string;
  statusName: string;
  projectKey: string;
  projectId: string;
  assigneeName: string;
  attachments: Array<{ id: string; filename: string; mimeType: string; size: number; created: string }>;
  remoteLinks: Array<{ id: number; title: string; url: string; isConfluence: boolean }>;
}

export interface TwgContextPayload {
  source: 'TEAMWORK_GRAPH' | 'JIRA_REST_FALLBACK';
  workItemsSource?: 'TEAMWORK_GRAPH' | 'JIRA_REST_FALLBACK';
  teamsSource?: 'TEAMWORK_GRAPH' | 'UNAVAILABLE';
  linksSource?: 'TEAMWORK_GRAPH' | 'UNAVAILABLE';
  spaceAri: string;
  workItemAri?: string;
  queriesExecuted: string[];
  spaceWorkItems: Array<{ id: string; key: string; title: string; status: string; assignee: string }>;
  spaceTeams: Array<{ id: string; name: string }>;
  linkedPullRequests: Array<{ id: string; title: string; url: string; state: string }>;
  linkedDeployments: Array<{ id: string; title: string; url: string; state: string }>;
  diagnostics: string[];
}

export interface TwgSyncPayload {
  ok?: boolean;
  connectionStatus: 'CONNECTED' | 'AWAITING_ADMIN_CONNECTION';
  connectionId?: string;
  lastSyncAt?: string;
  objectsSynced: number;
  acceptedCount?: number;
  rejectedCount?: number;
  message: string;
}

export interface IssueStateResponse {
  registered: boolean;
  issue: IssueMeta;
  siteOrigin: string;
  projectRfcCount?: number;
  rfc?: RfcRecord;
  concurrentRules?: NetworkRule[];
  concurrentRfcKeys?: string[];
  concurrentRfcs?: Array<{
    issueKey: string;
    title: string;
    ownerTeam: string;
    framework: RegulatoryFrameworkId;
    ruleCount: number;
    lastVerdict: string;
  }>;
  evaluation?: EvaluationResult;
  frameworks: Array<(typeof FRAMEWORK_PACKS)[RegulatoryFrameworkId]>;
  twgContext: TwgContextPayload;
  twgSync: TwgSyncPayload;
}

export interface ProjectStateResponse {
  project: { id: string; key: string; name: string };
  siteOrigin: string;
  rfcs: Array<{
    issueKey: string;
    title: string;
    ownerTeam: string;
    framework: RegulatoryFrameworkId;
    sourceFormat: string;
    sourceLabel: string;
    ruleCount: number;
    verdict: EvaluationResult['verdict'];
    findingCount: number;
    compositionalCount: number;
    anomalyCount: number;
    unknownCount: number;
    proofDigest: string;
    concurrentRfcKeys: string[];
    twgSyncedAt?: string;
    updatedAt: string;
    topFinding: string | null;
  }>;
  compositionalCollisions: Array<{
    rfcKeys: string[];
    controlCode: string;
    title: string;
    pathNames: string;
  }>;
  frameworks: Array<(typeof FRAMEWORK_PACKS)[RegulatoryFrameworkId]>;
  twgContext: TwgContextPayload;
  twgSync: TwgSyncPayload;
}

export interface RuntimeSurface {
  isForge: boolean;
  surface: 'issue' | 'project';
  issueKey?: string;
  projectKey?: string;
}

// Standalone preview in-memory state (used only when opened outside Jira Cloud for local testing & Playwright QA)
let mockRfcs: RfcRecord[] | null = null;
let mockConnected = true;

function initMockWorkspace(): RfcRecord[] {
  if (mockRfcs) return mockRfcs;
  const scenario = DEMO_SCENARIOS[0];
  const keys = ['CAB-12', 'CAB-14', 'CAB-15'];
  const nowIso = '2026-12-13T04:00:00.000Z';
  const list: RfcRecord[] = scenario.rfcs.map((spec, idx) => ({
    issueKey: keys[idx],
    projectKey: 'CAB',
    title: spec.summary,
    ownerTeam: spec.ownerTeam,
    framework: scenario.framework,
    sourceFormat: spec.sourceFormat,
    sourceLabel: spec.sourceLabel,
    zones: scenario.zones,
    baselineRules: scenario.baselineRules,
    proposedRules: spec.proposedRules.map((r) => ({ ...r, rfcIssueKey: keys[idx], origin: 'PROPOSED_RFC' })),
    unknownReferences: [],
    waivers: [],
    lastVerdict: 'VERIFIED_SAFE',
    lastProofDigest: '',
    twgSyncedAt: nowIso,
    twgObjectId: `zonediff-rfc-${keys[idx]}`,
    updatedAt: nowIso,
  }));
  for (const rfc of list) {
    const concurrent = list
      .filter((o) => o.issueKey !== rfc.issueKey)
      .flatMap((o) => o.proposedRules.map((r) => ({ ...r, origin: 'CONCURRENT_RFC' as const, rfcIssueKey: o.issueKey })));
    const ev = evaluateSegmentation({
      framework: rfc.framework,
      zones: rfc.zones,
      baselineRules: rfc.baselineRules,
      proposedRules: rfc.proposedRules,
      concurrentRules: concurrent,
      unknownReferences: rfc.unknownReferences,
      waivers: rfc.waivers,
    });
    rfc.lastVerdict = ev.verdict;
    rfc.lastProofDigest = ev.proofDigestSha256;
  }
  mockRfcs = list;
  return list;
}

export async function detectRuntimeSurface(): Promise<RuntimeSurface> {
  const inIframe = (() => {
    try {
      return window.self !== window.top;
    } catch {
      return true;
    }
  })();

  if (inIframe) {
    try {
      const bridge = await getForgeBridge();
      // Enable native Atlassian Design System theming so Jira dark/light mode syncs onto <html>
      void bridge.view.theme.enable().catch(() => {});
      const ctx = (await Promise.race([
        bridge.view.getContext(),
        new Promise<null>((resolve) => setTimeout(() => resolve(null), 3500)),
      ])) as {
        moduleKey?: string;
        theme?: { colorMode?: string };
        extension?: { issue?: { key?: string }; project?: { key?: string } };
      } | null;
      if (ctx?.theme?.colorMode === 'dark' && !document.documentElement.getAttribute('data-color-mode')) {
        document.documentElement.setAttribute('data-color-mode', 'dark');
      }
      if (ctx && (ctx.moduleKey || ctx.extension)) {
        const isProject = ctx.moduleKey?.includes('project') && !ctx.extension?.issue?.key;
        return {
          isForge: true,
          surface: isProject ? 'project' : 'issue',
          issueKey: ctx.extension?.issue?.key,
          projectKey: ctx.extension?.project?.key,
        };
      }
    } catch {
      // Fall through to standalone preview mode
    }
  }

  const params = new URLSearchParams(window.location.search);
  const requestedTheme = params.get('theme');
  if (requestedTheme === 'dark' || requestedTheme === 'light') {
    document.documentElement.setAttribute('data-color-mode', requestedTheme);
  }
  const surface = params.get('surface') === 'project' ? 'project' : 'issue';
  const issueKey = params.get('issue') || 'CAB-14';
  const empty = params.get('empty') === '1';
  if (empty) {
    mockRfcs = [];
  } else {
    initMockWorkspace();
  }
  return { isForge: false, surface, issueKey, projectKey: 'CAB' };
}

export async function openJiraUrl(url: string, isForge: boolean): Promise<void> {
  if (isForge) {
    const bridge = await getForgeBridge();
    await bridge.router.open(url);
  } else {
    window.open(url, '_blank', 'noopener,noreferrer');
  }
}

export async function apiGetIssueState(isForge: boolean, issueKey?: string): Promise<IssueStateResponse> {
  if (isForge) {
    const bridge = await getForgeBridge();
    return (await bridge.invoke('getIssueState', { issueKey })) as IssueStateResponse;
  }
  const list = initMockWorkspace();
  const key = issueKey || 'CAB-14';
  const rfc = list.find((r) => r.issueKey === key);
  const twgContext: TwgContextPayload = {
    source: 'TEAMWORK_GRAPH',
    workItemsSource: 'TEAMWORK_GRAPH',
    teamsSource: 'TEAMWORK_GRAPH',
    linksSource: 'TEAMWORK_GRAPH',
    spaceAri: 'ari:cloud:jira:preview-cloud:project/10001',
    workItemAri: `ari:cloud:jira:preview-cloud:issue/${key}`,
    queriesExecuted: [
      'zonediff_spaceWorkItems',
      'zonediff_spaceTeams',
      'zonediff_itemPullRequests',
      'zonediff_itemDeployments',
    ],
    spaceWorkItems: list.map((r) => ({
      id: r.issueKey,
      key: r.issueKey,
      title: r.title,
      status: 'CAB Review',
      assignee: r.ownerTeam,
    })),
    spaceTeams: [
      { id: 'team-int', name: 'Integration Ops' },
      { id: 'team-cdp', name: 'Clinical Data Platform' },
      { id: 'team-rad', name: 'Radiology Systems' },
    ],
    linkedPullRequests: [
      {
        id: 'pr-418',
        title: 'PR #418: Update billing-etl security group ingress',
        url: 'https://github.com/example/infra/pull/418',
        state: 'OPEN',
      },
    ],
    linkedDeployments: [
      {
        id: 'dep-92',
        title: 'prod-us-east-clinical-vpc (v2026.12.1)',
        url: 'https://github.com/example/infra/deployments',
        state: 'SUCCESSFUL',
      },
    ],
    diagnostics: [],
  };
  const twgSync: TwgSyncPayload = mockConnected
    ? {
        connectionStatus: 'CONNECTED',
        connectionId: 'conn-preview-twg',
        lastSyncAt: '2026-12-13T04:00:00.000Z',
        objectsSynced: list.length + HOSPITAL_HIPAA_ZONES.length,
        message: `Connected (${list.length + HOSPITAL_HIPAA_ZONES.length} object(s) indexed in Teamwork Graph).`,
      }
    : {
        connectionStatus: 'AWAITING_ADMIN_CONNECTION',
        objectsSynced: 0,
        message: 'Connector awaiting enablement in Atlassian Administration.',
      };

  const issue: IssueMeta = {
    id: '10142',
    key,
    summary: rfc?.title ?? 'CHG: Open Billing ETL Postgres 5432 to EHR Patient DB',
    statusName: 'CAB Review',
    projectKey: 'CAB',
    projectId: '10001',
    assigneeName: rfc?.ownerTeam ?? 'Clinical Data Platform',
    attachments: [{ id: 'att-1', filename: 'meridian-pci-sg.json', mimeType: 'application/json', size: 1842, created: '2026-12-13T03:00:00Z' }],
    remoteLinks: [{ id: 1, title: 'HIPAA Clinical Network Runbook', url: 'https://example.atlassian.net/wiki/spaces/SEC/pages/101', isConfluence: true }],
  };

  if (!rfc) {
    return {
      registered: false,
      issue,
      siteOrigin: 'https://example.atlassian.net',
      projectRfcCount: list.length,
      frameworks: Object.values(FRAMEWORK_PACKS),
      twgContext,
      twgSync,
    };
  }

  const siblings = list.filter((s) => s.issueKey !== rfc.issueKey);
  const concurrentRules = siblings.flatMap((s) =>
    s.proposedRules.map((r) => ({ ...r, origin: 'CONCURRENT_RFC' as const, rfcIssueKey: s.issueKey }))
  );
  const evaluation = evaluateSegmentation({
    framework: rfc.framework,
    zones: rfc.zones,
    baselineRules: rfc.baselineRules,
    proposedRules: rfc.proposedRules,
    concurrentRules,
    unknownReferences: rfc.unknownReferences,
    waivers: rfc.waivers,
  });

  return {
    registered: true,
    issue,
    siteOrigin: 'https://example.atlassian.net',
    rfc,
    concurrentRules,
    concurrentRfcKeys: siblings.map((s) => s.issueKey),
    concurrentRfcs: siblings.map((s) => ({
      issueKey: s.issueKey,
      title: s.title,
      ownerTeam: s.ownerTeam,
      framework: s.framework,
      ruleCount: s.proposedRules.length,
      lastVerdict: s.lastVerdict,
    })),
    evaluation,
    frameworks: Object.values(FRAMEWORK_PACKS),
    twgContext,
    twgSync,
  };
}

export async function apiGetProjectState(isForge: boolean, projectKey?: string): Promise<ProjectStateResponse> {
  if (isForge) {
    const bridge = await getForgeBridge();
    return (await bridge.invoke('getProjectState', { projectKey })) as ProjectStateResponse;
  }
  const list = initMockWorkspace();
  const rfcs = list.map((rfc) => {
    const siblings = list.filter((s) => s.issueKey !== rfc.issueKey);
    const concurrentRules = siblings.flatMap((s) =>
      s.proposedRules.map((r) => ({ ...r, origin: 'CONCURRENT_RFC' as const, rfcIssueKey: s.issueKey }))
    );
    const ev = evaluateSegmentation({
      framework: rfc.framework,
      zones: rfc.zones,
      baselineRules: rfc.baselineRules,
      proposedRules: rfc.proposedRules,
      concurrentRules,
      unknownReferences: rfc.unknownReferences,
      waivers: rfc.waivers,
    });
    return {
      issueKey: rfc.issueKey,
      title: rfc.title,
      ownerTeam: rfc.ownerTeam,
      framework: rfc.framework,
      sourceFormat: rfc.sourceFormat,
      sourceLabel: rfc.sourceLabel,
      ruleCount: rfc.proposedRules.length,
      verdict: ev.verdict,
      findingCount: ev.findings.length,
      compositionalCount: ev.findings.filter((f) => f.isCompositional).length,
      anomalyCount: ev.anomalies.length,
      unknownCount: ev.unknownReferences.length,
      proofDigest: ev.proofDigestSha256,
      concurrentRfcKeys: siblings.map((s) => s.issueKey),
      twgSyncedAt: rfc.twgSyncedAt,
      updatedAt: rfc.updatedAt,
      topFinding: ev.findings[0]?.title ?? null,
    };
  });

  const collisions: ProjectStateResponse['compositionalCollisions'] = [];
  const seen = new Set<string>();
  for (const rfc of list) {
    const siblings = list.filter((s) => s.issueKey !== rfc.issueKey);
    const concurrentRules = siblings.flatMap((s) =>
      s.proposedRules.map((r) => ({ ...r, origin: 'CONCURRENT_RFC' as const, rfcIssueKey: s.issueKey }))
    );
    const ev = evaluateSegmentation({
      framework: rfc.framework,
      zones: rfc.zones,
      baselineRules: rfc.baselineRules,
      proposedRules: rfc.proposedRules,
      concurrentRules,
    });
    for (const f of ev.findings) {
      if (!f.isCompositional) continue;
      const k = `${f.involvedRfcKeys.slice().sort().join('+')}::${f.controlCode}`;
      if (seen.has(k)) continue;
      seen.add(k);
      collisions.push({
        rfcKeys: f.involvedRfcKeys.slice().sort(),
        controlCode: f.controlCode,
        title: f.title,
        pathNames: f.pathZoneIds.map((id) => rfc.zones.find((z) => z.id === id)?.name ?? id).join(' -> '),
      });
    }
  }

  return {
    project: { id: '10001', key: 'CAB', name: 'Northstar Clinical CAB' },
    siteOrigin: 'https://example.atlassian.net',
    rfcs,
    compositionalCollisions: collisions,
    frameworks: Object.values(FRAMEWORK_PACKS),
    twgContext: {
      source: 'TEAMWORK_GRAPH',
      workItemsSource: 'TEAMWORK_GRAPH',
      teamsSource: 'TEAMWORK_GRAPH',
      linksSource: 'UNAVAILABLE',
      spaceAri: 'ari:cloud:jira:preview-cloud:project/10001',
      queriesExecuted: ['zonediff_spaceWorkItems', 'zonediff_spaceTeams'],
      spaceWorkItems: list.map((r) => ({ id: r.issueKey, key: r.issueKey, title: r.title, status: 'CAB Review', assignee: r.ownerTeam })),
      spaceTeams: [
        { id: 'team-int', name: 'Integration Ops' },
        { id: 'team-cdp', name: 'Clinical Data Platform' },
        { id: 'team-rad', name: 'Radiology Systems' },
      ],
      linkedPullRequests: [],
      linkedDeployments: [],
      diagnostics: [],
    },
    twgSync: {
      connectionStatus: 'CONNECTED',
      connectionId: 'conn-preview-twg',
      lastSyncAt: '2026-12-13T04:00:00.000Z',
      objectsSynced: list.length + HOSPITAL_HIPAA_ZONES.length,
      message: `Connected (${list.length + HOSPITAL_HIPAA_ZONES.length} object(s) indexed in Teamwork Graph).`,
    },
  };
}

export async function apiSaveRulesPatch(
  isForge: boolean,
  issueKey: string,
  proposedRules: NetworkRule[],
  framework: RegulatoryFrameworkId
): Promise<{ ok: boolean; verdict: string; syncRes?: TwgSyncPayload }> {
  if (isForge) {
    const bridge = await getForgeBridge();
    return (await bridge.invoke('saveRulesPatch', { issueKey, proposedRules, framework })) as {
      ok: boolean;
      verdict: string;
      syncRes?: TwgSyncPayload;
    };
  }
  const list = initMockWorkspace();
  const target = list.find((r) => r.issueKey === issueKey);
  if (target) {
    target.proposedRules = proposedRules;
    target.framework = framework;
    target.updatedAt = new Date().toISOString();
  }
  return {
    ok: true,
    verdict: 'UPDATED',
    syncRes: {
      ok: true,
      connectionStatus: 'CONNECTED',
      objectsSynced: list.length + HOSPITAL_HIPAA_ZONES.length,
      acceptedCount: list.length + HOSPITAL_HIPAA_ZONES.length,
      rejectedCount: 0,
      message: `Synced ${list.length + HOSPITAL_HIPAA_ZONES.length} ZoneDiff topology & proof document(s) to Teamwork Graph (0 rejected). Rovo Search typically reflects updated proofs within 1 to 3 minutes.`,
    },
  };
}

export async function apiImportConfig(
  isForge: boolean,
  payload: {
    issueKey: string;
    rawText?: string;
    sourceLabel?: string;
    framework: RegulatoryFrameworkId;
    ownerTeam?: string;
    attachmentId?: string;
  }
): Promise<{ ok: boolean; parseNotes: string[] }> {
  if (isForge) {
    const bridge = await getForgeBridge();
    return (await bridge.invoke('importConfig', payload)) as { ok: boolean; parseNotes: string[] };
  }
  const list = initMockWorkspace();
  const raw = payload.attachmentId ? SAMPLE_AWS_PCI_SG_JSON : payload.rawText ?? '';
  const parsed = detectAndParseNetworkConfig(raw, payload.sourceLabel ?? 'imported.json', [], 'PROPOSED_RFC', payload.issueKey);
  const idx = list.findIndex((r) => r.issueKey === payload.issueKey);
  const rec: RfcRecord = {
    issueKey: payload.issueKey,
    projectKey: 'CAB',
    title: `Imported ${parsed.sourceLabel}`,
    ownerTeam: payload.ownerTeam ?? 'Network Security',
    framework: payload.framework,
    sourceFormat: parsed.format,
    sourceLabel: parsed.sourceLabel,
    zones: parsed.zones,
    baselineRules: [],
    proposedRules: parsed.rules,
    unknownReferences: parsed.unknownReferences,
    waivers: [],
    lastVerdict: 'BLOCKED',
    lastProofDigest: '',
    updatedAt: new Date().toISOString(),
  };
  if (idx >= 0) list[idx] = rec;
  else list.push(rec);
  return { ok: true, parseNotes: parsed.parseNotes };
}

export async function apiLoadSingleIssuePreset(
  isForge: boolean,
  issueKey: string,
  preset: 'hipaa_compositional' | 'aws_pci' | 'terraform_ot' | 'palo_alto_csv'
): Promise<{ ok: boolean }> {
  if (isForge) {
    const bridge = await getForgeBridge();
    return (await bridge.invoke('loadSingleIssuePreset', { issueKey, preset })) as { ok: boolean };
  }
  if (preset === 'aws_pci') {
    await apiImportConfig(false, { issueKey, rawText: SAMPLE_AWS_PCI_SG_JSON, sourceLabel: 'meridian-pci-sg.json', framework: 'PCI_DSS_CDE', ownerTeam: 'Payments Infrastructure' });
  } else if (preset === 'terraform_ot') {
    await apiImportConfig(false, { issueKey, rawText: SAMPLE_TERRAFORM_OT_PLAN_JSON, sourceLabel: 'cascade-grid-tfplan.json', framework: 'PURDUE_OT', ownerTeam: 'Grid Control Engineering' });
  } else if (preset === 'palo_alto_csv') {
    const parsed = detectAndParseNetworkConfig(SAMPLE_PALO_ALTO_CSV, 'palo-alto-change.csv', HOSPITAL_HIPAA_ZONES, 'PROPOSED_RFC', issueKey);
    const list = initMockWorkspace();
    const rec: RfcRecord = {
      issueKey,
      projectKey: 'CAB',
      title: 'Palo Alto Firewall Rulebase',
      ownerTeam: 'Firewall Ops',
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
      updatedAt: new Date().toISOString(),
    };
    const idx = list.findIndex((r) => r.issueKey === issueKey);
    if (idx >= 0) list[idx] = rec;
    else list.push(rec);
  } else {
    mockRfcs = null;
    initMockWorkspace();
  }
  return { ok: true };
}

export async function apiRecordWaiver(
  isForge: boolean,
  payload: { issueKey: string; findingId: string; rationale: string; daysValid: number }
): Promise<{ ok: boolean; waiver?: CabWaiver; syncRes?: TwgSyncPayload }> {
  if (isForge) {
    const bridge = await getForgeBridge();
    return (await bridge.invoke('recordWaiver', payload)) as {
      ok: boolean;
      waiver?: CabWaiver;
      syncRes?: TwgSyncPayload;
    };
  }
  const list = initMockWorkspace();
  const rfc = list.find((r) => r.issueKey === payload.issueKey);
  if (rfc) {
    const siblings = list.filter((s) => s.issueKey !== rfc.issueKey);
    const concurrentRules = siblings.flatMap((s) => s.proposedRules.map((r) => ({ ...r, origin: 'CONCURRENT_RFC' as const, rfcIssueKey: s.issueKey })));
    const ev = evaluateSegmentation({
      framework: rfc.framework,
      zones: rfc.zones,
      baselineRules: rfc.baselineRules,
      proposedRules: rfc.proposedRules,
      concurrentRules,
      unknownReferences: rfc.unknownReferences,
      waivers: rfc.waivers,
    });
    const waiver: CabWaiver = {
      id: `wav-${Date.now()}`,
      issueKey: payload.issueKey,
      findingId: payload.findingId,
      approverAccountId: 'preview-sec-lead',
      approverName: 'CAB Security Approver',
      rationale: payload.rationale,
      createdAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + payload.daysValid * 86400 * 1000).toISOString(),
      proofDigestAtWaiver: ev.proofDigestSha256,
    };
    rfc.waivers = [waiver, ...rfc.waivers];
    return { ok: true, waiver };
  }
  return { ok: false };
}

export async function apiAttachProof(isForge: boolean, issueKey: string): Promise<{ ok: boolean; filename: string }> {
  if (isForge) {
    const bridge = await getForgeBridge();
    return (await bridge.invoke('attachProof', { issueKey })) as { ok: boolean; filename: string };
  }
  return { ok: true, filename: `zonediff-proof-${issueKey}.md` };
}

export async function apiCreateRemediationTask(
  isForge: boolean,
  payload: { issueKey: string; findingTitle: string; controlCode: string; remediationHint: string }
): Promise<{ ok: boolean; createdKey: string }> {
  if (isForge) {
    const bridge = await getForgeBridge();
    return (await bridge.invoke('createRemediationTask', payload)) as { ok: boolean; createdKey: string };
  }
  return { ok: true, createdKey: 'CAB-19' };
}

export async function apiSeedDemoWorkspace(
  isForge: boolean,
  projectKey?: string
): Promise<{ ok: boolean; createdKeys: string[]; breachIssueKey: string; syncRes?: TwgSyncPayload }> {
  if (isForge) {
    const bridge = await getForgeBridge();
    return (await bridge.invoke('seedDemoWorkspace', { projectKey })) as {
      ok: boolean;
      createdKeys: string[];
      breachIssueKey: string;
      syncRes?: TwgSyncPayload;
    };
  }
  mockRfcs = null;
  const list = initMockWorkspace();
  return { ok: true, createdKeys: list.map((r) => r.issueKey), breachIssueKey: list[1].issueKey };
}

export async function apiTriggerTwgSync(isForge: boolean, projectKey?: string): Promise<TwgSyncPayload> {
  if (isForge) {
    const bridge = await getForgeBridge();
    return (await bridge.invoke('triggerTwgSync', { projectKey })) as TwgSyncPayload;
  }
  mockConnected = true;
  const list = initMockWorkspace();
  return {
    connectionStatus: 'CONNECTED',
    connectionId: 'conn-preview-twg',
    lastSyncAt: new Date().toISOString(),
    objectsSynced: list.length + HOSPITAL_HIPAA_ZONES.length,
    acceptedCount: list.length + HOSPITAL_HIPAA_ZONES.length,
    rejectedCount: 0,
    message: `Synced ${list.length + HOSPITAL_HIPAA_ZONES.length} ZoneDiff topology & proof documents to Teamwork Graph.`,
  };
}
