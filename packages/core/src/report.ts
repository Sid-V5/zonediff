import { FRAMEWORK_PACKS } from './policies';
import type { CabWaiver, EvaluationResult, NetworkRule, SecurityZone } from './types';

export interface ProofReportInput {
  issueKey: string;
  issueTitle: string;
  ownerTeam: string;
  sourceLabel: string;
  zones: SecurityZone[];
  proposedRules: NetworkRule[];
  concurrentRfcKeys: string[];
  concurrentSource?: 'TEAMWORK_GRAPH' | 'JIRA_REST_FALLBACK';
  evaluation: EvaluationResult;
  waivers: CabWaiver[];
}

export function buildCabProofMarkdown(input: ProofReportInput): string {
  const {
    issueKey,
    issueTitle,
    ownerTeam,
    sourceLabel,
    zones,
    proposedRules,
    concurrentRfcKeys,
    evaluation,
    waivers,
  } = input;

  const zoneById = new Map(zones.map((z) => [z.id, z]));
  const pack = FRAMEWORK_PACKS[evaluation.framework] ?? FRAMEWORK_PACKS.HIPAA_CLINICAL;
  const lines: string[] = [];

  lines.push(`# ZoneDiff CAB Segmentation Proof: ${issueKey}`);
  lines.push('');
  lines.push(`- **Change Request:** ${issueKey} (${issueTitle})`);
  lines.push(`- **Owning Team:** ${ownerTeam}`);
  lines.push(`- **Regulatory Pack:** ${pack.name} (${pack.sector})`);
  lines.push(`- **Verdict:** \`${evaluation.verdict}\``);
  lines.push(`- **Proof Digest (SHA-256):** \`${evaluation.proofDigestSha256}\``);
  lines.push(`- **Source Artifact:** ${sourceLabel}`);
  lines.push(`- **Evaluated At (UTC):** ${evaluation.evaluatedAt}`);
  const concurrentLabel =
    input.concurrentSource === 'TEAMWORK_GRAPH'
      ? 'concurrent Teamwork Graph RFCs'
      : 'concurrent project RFCs';
  lines.push(
    `- **Rules Evaluated:** ${evaluation.totalRulesEvaluated} total (${evaluation.baselineRuleCount} baseline, ${evaluation.proposedRuleCount} proposed, ${evaluation.concurrentRuleCount} ${concurrentLabel})`
  );
  if (concurrentRfcKeys.length > 0) {
    lines.push(`- **Concurrent Open RFCs Analyzed:** ${concurrentRfcKeys.join(', ')}`);
  }
  lines.push('');

  lines.push('## Segmentation Findings');
  if (evaluation.findings.length === 0) {
    lines.push('No segmentation boundary violations detected under the active policy pack.');
  } else {
    for (const f of evaluation.findings) {
      const pathText = f.pathZoneIds.map((id) => zoneById.get(id)?.name ?? id).join(' -> ');
      lines.push(`### [${f.severity}] ${f.title} (${f.controlCode})`);
      lines.push(`- **Classification:** \`${f.kind}\``);
      lines.push(`- **Path:** ${pathText}`);
      if (f.involvedRfcKeys.length > 0) {
        lines.push(`- **Involved RFCs:** ${f.involvedRfcKeys.join(', ')}`);
      }
      lines.push(`- **Details:** ${f.summary}`);
      lines.push(`- **Recommended Fix:** ${f.remediationHint}`);
      lines.push('');
    }
  }
  lines.push('');

  if (evaluation.unknownReferences.length > 0) {
    lines.push('## Unmodeled / Dynamic References (Fail-Closed)');
    for (const unk of evaluation.unknownReferences) {
      lines.push(`- **\`${unk.token}\`** (${unk.severity}): ${unk.reason}`);
    }
    lines.push('');
  }

  if (evaluation.anomalies.length > 0) {
    lines.push('## Rule Precedence & Hygiene Anomalies');
    for (const anom of evaluation.anomalies) {
      lines.push(`- **\`${anom.kind}\`** on \`${anom.ruleName}\`: ${anom.reason}`);
    }
    lines.push('');
  }

  lines.push('## Proposed Rules Snapshot');
  lines.push('| Priority | Action | Source Zone | Source CIDR | Dest Zone | Dest CIDR | Proto/Port |');
  lines.push('|---:|---|---|---|---|---|---|');
  for (const r of proposedRules.filter((x) => x.enabled !== false)) {
    const srcName = zoneById.get(r.sourceZoneId)?.name ?? r.sourceZoneId;
    const dstName = zoneById.get(r.destZoneId)?.name ?? r.destZoneId;
    lines.push(
      `| ${r.priority} | ${r.action} | ${srcName} | \`${r.sourceCidr}\` | ${dstName} | \`${r.destCidr}\` | \`${r.protocol}/${r.portRange}\` |`
    );
  }
  lines.push('');

  if (waivers.length > 0) {
    lines.push('## Recorded CAB Waivers');
    for (const w of waivers) {
      const expired = Number.isFinite(Date.parse(w.expiresAt)) && Date.parse(w.expiresAt) <= Date.now();
      const valid = !expired && w.proofDigestAtWaiver === evaluation.proofDigestSha256;
      const statusLabel = expired ? 'EXPIRED' : valid ? 'ACTIVE' : 'SUPERSEDED BY RULE EDIT';
      lines.push(
        `- **${w.findingId}** by ${w.approverName} (expires ${w.expiresAt}) [${statusLabel}]: ${w.rationale}`
      );
    }
    lines.push('');
  }

  lines.push('---');
  lines.push('Generated deterministically inside Atlassian Forge by ZoneDiff (zero external egress).');
  return lines.join('\n');
}

export function buildTeamworkGraphDocumentText(input: ProofReportInput): {
  summary: string;
  extractedText: string;
} {
  const { issueKey, issueTitle, ownerTeam, zones, evaluation, concurrentRfcKeys } = input;
  const zoneById = new Map(zones.map((z) => [z.id, z]));
  const zoneNames = zones.map((z) => `${z.name} (${z.cidrs.join(', ')})`).join('; ');
  const findingLines = evaluation.findings.map((f) => {
    const p = f.pathZoneIds.map((id) => zoneById.get(id)?.name ?? id).join(' -> ');
    return `${f.controlCode} ${f.kind}: ${p} (${f.involvedRfcKeys.join('+') || issueKey})`;
  });

  const summary =
    `ZoneDiff CAB Verdict for ${issueKey} (${issueTitle}): ${evaluation.verdict}. ` +
    `Framework: ${evaluation.framework}. Team: ${ownerTeam}. ` +
    `Findings: ${evaluation.findings.length}. Unknown refs: ${evaluation.unknownReferences.length}. ` +
    `SHA-256: ${evaluation.proofDigestSha256.slice(0, 16)}.`;

  const extractedText = [
    summary,
    `Zones: ${zoneNames}`,
    concurrentRfcKeys.length > 0 ? `Concurrent RFCs: ${concurrentRfcKeys.join(', ')}` : '',
    findingLines.length > 0 ? `Violations: ${findingLines.join(' | ')}` : 'Violations: none (segmentation verified).',
  ]
    .filter(Boolean)
    .join('\n');

  return { summary, extractedText };
}
