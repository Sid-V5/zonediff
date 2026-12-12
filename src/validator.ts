import { evaluateSegmentation } from '../packages/core/src/index';
import { getGateCacheEntry, getRfcRecord, listProjectRfcs } from './store';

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

    const projectRfcs = await listProjectRfcs(rfc.projectKey);
    const concurrentRules = projectRfcs
      .filter((other) => other.issueKey !== rfc.issueKey)
      .flatMap((other) =>
        other.proposedRules.map((r) => ({
          ...r,
          origin: 'CONCURRENT_RFC' as const,
          rfcIssueKey: other.issueKey,
        }))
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
    // Fallback to KVS cache if SQL times out transiently
    const cached = await getGateCacheEntry(issueKey);
    if (!cached || cached.verdict === 'VERIFIED_SAFE' || cached.verdict === 'WAIVED') {
      return { result: true };
    }
    console.warn('Validator fell back to KVS cache after SQL error:', err);
    return {
      result: false,
      errorMessage: `ZoneDiff CAB Gate blocked ${issueKey} (${cached.verdict}): ${cached.topReason || 'Unwaived segmentation breach detected.'}`,
    };
  }
}
