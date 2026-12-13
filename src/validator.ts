import { evaluateSegmentation, type SecurityZone } from '../packages/core/src/index';
import { getGateCacheEntry, getRfcRecord, listLiveProjectRfcs } from './store';

export interface WorkflowValidatorEvent {
  issue?: {
    key?: string;
    id?: string;
  };
}

export interface WorkflowValidatorResult {
  result: boolean;
  errorMessage?: string;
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

export async function runCabWorkflowValidator(
  event: WorkflowValidatorEvent
): Promise<WorkflowValidatorResult> {
  const issueKey = event?.issue?.key;
  if (!issueKey) {
    return { result: true };
  }

  // Strictly opt-in: ordinary Jira tasks and remediation sub-tasks not registered in ZoneDiff ALWAYS pass
  try {
    const rfc = await getRfcRecord(issueKey);
    if (!rfc) {
      return { result: true };
    }

    const projectRfcs = await listLiveProjectRfcs(rfc.projectKey);
    let mergedZones = [...rfc.zones];
    const concurrentRules = [];
    for (const other of projectRfcs) {
      if (other.issueKey === rfc.issueKey) continue;
      mergedZones = mergeZones(mergedZones, other.zones);
      for (const r of other.proposedRules) {
        concurrentRules.push({
          ...r,
          origin: 'CONCURRENT_RFC' as const,
          rfcIssueKey: other.issueKey,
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

    if (evaluation.verdict === 'VERIFIED_SAFE' || evaluation.verdict === 'WAIVED') {
      return { result: true };
    }

    if (evaluation.verdict === 'MANUAL_REVIEW') {
      const tokens = evaluation.unknownReferences
        .slice(0, 2)
        .map((u) => u.token)
        .join(', ');
      return {
        result: false,
        errorMessage: `ZoneDiff CAB Gate blocked ${issueKey}: ${evaluation.unknownReferences.length} unmodeled reference(s) (${tokens}) require manual CAB verification.`,
      };
    }

    const topFinding = evaluation.findings[0];
    return {
      result: false,
      errorMessage: `ZoneDiff CAB Gate blocked ${issueKey}: ${evaluation.findings.length} unwaived segmentation breach(es). Top finding: [${topFinding?.controlCode ?? 'SEG'}] ${topFinding?.title ?? 'Boundary violation'}. Narrow CIDR or record a CAB waiver in ZoneDiff.`,
    };
  } catch (err) {
    // Fail closed when live Forge SQL verification cannot be established after retries.
    // Check KVS cache only to surface a more specific breach reason if already cached as failing.
    console.warn('Validator failed closed after Forge SQL error:', err);
    try {
      const cached = await getGateCacheEntry(issueKey);
      if (cached && (cached.verdict === 'BLOCKED' || cached.verdict === 'MANUAL_REVIEW')) {
        return {
          result: false,
          errorMessage: `ZoneDiff CAB Gate blocked ${issueKey} (${cached.verdict}): ${cached.topReason || 'Unwaived segmentation breach detected.'}`,
        };
      }
      if (cached) {
        return {
          result: false,
          errorMessage: `ZoneDiff CAB Gate could not re-verify live cross-RFC segmentation or waiver expiry for ${issueKey} because Forge SQL is temporarily unreachable. Retry this transition shortly.`,
        };
      }
    } catch (cacheErr) {
      console.warn('Validator KVS cache lookup also failed:', cacheErr);
    }
    return {
      result: false,
      errorMessage: `ZoneDiff CAB Gate could not establish a live verification verdict for ${issueKey} because Forge SQL is temporarily unreachable. Retry this transition shortly.`,
    };
  }
}
