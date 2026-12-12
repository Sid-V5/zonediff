export type RegulatoryFrameworkId = 'HIPAA_CLINICAL' | 'PCI_DSS_CDE' | 'PURDUE_OT' | 'CUSTOM';

export type ZoneTier = 'EXTERNAL' | 'DMZ' | 'CORPORATE' | 'APPLICATION' | 'RESTRICTED_DATA' | 'OT_INDUSTRIAL';

export type RuleAction = 'ALLOW' | 'DENY';

export type Protocol = 'tcp' | 'udp' | 'icmp' | 'any';

export type RuleOrigin = 'BASELINE' | 'PROPOSED_RFC' | 'CONCURRENT_RFC';

export type InputFormat = 'aws_sg_json' | 'terraform_plan_json' | 'firewall_csv' | 'zonediff_json';

export interface CidrRange {
  raw: string;
  canonical: string;
  start: number;
  end: number;
  prefix: number;
  hostCount: number;
}

export interface PortInterval {
  raw: string;
  from: number;
  to: number;
}

export interface SecurityZone {
  id: string;
  name: string;
  tier: ZoneTier;
  cidrs: string[];
  description: string;
  ownerTeam?: string;
  sensitivity: 'PUBLIC' | 'INTERNAL' | 'RESTRICTED' | 'CRITICAL';
}

export interface NetworkRule {
  id: string;
  name: string;
  priority: number;
  action: RuleAction;
  sourceZoneId: string;
  destZoneId: string;
  sourceCidr: string;
  destCidr: string;
  protocol: Protocol;
  portRange: string;
  origin: RuleOrigin;
  rfcIssueKey?: string;
  ownerTeam?: string;
  comment?: string;
  enabled?: boolean;
}

export interface UnknownReference {
  id: string;
  ruleId: string;
  rfcIssueKey?: string;
  token: string;
  reason: string;
  severity: 'HIGH' | 'MEDIUM';
}

export interface ForbiddenPathPolicy {
  id: string;
  framework: RegulatoryFrameworkId;
  controlCode: string;
  title: string;
  description: string;
  fromTiers: ZoneTier[];
  toTiers: ZoneTier[];
  forbiddenPorts?: string[];
  maxAllowedPrefixToRestricted?: number;
  disallowAnyPortToRestricted?: boolean;
  severity: 'CRITICAL' | 'HIGH';
}

export interface ReachabilityHop {
  ruleId: string;
  ruleName: string;
  fromZoneId: string;
  toZoneId: string;
  sourceCidr: string;
  destCidr: string;
  protocol: Protocol;
  portRange: string;
  origin: RuleOrigin;
  rfcIssueKey?: string;
  ownerTeam?: string;
}

export type BreachKind =
  | 'DIRECT_SEGMENTATION_BREACH'
  | 'TRANSITIVE_MULTI_HOP_BREACH'
  | 'CROSS_RFC_COMPOSITIONAL_BREACH'
  | 'OVERLY_BROAD_CIDR'
  | 'UNRESTRICTED_PORT_TO_CRITICAL_ZONE';

export interface SegmentationFinding {
  id: string;
  kind: BreachKind;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  controlCode: string;
  policyId: string;
  title: string;
  summary: string;
  pathZoneIds: string[];
  hops: ReachabilityHop[];
  involvedRfcKeys: string[];
  isCompositional: boolean;
  isMultiHop: boolean;
  remediationHint: string;
  suggestedPatch?: {
    ruleId: string;
    field: 'sourceCidr' | 'destCidr' | 'portRange' | 'action' | 'enabled';
    currentValue: string;
    recommendedValue: string;
    label: string;
  };
}

export type RuleAnomalyKind = 'SHADOWED_BY_ALLOW' | 'SHADOWED_BY_DENY' | 'REDUNDANT_RULE' | 'BROAD_CIDR_WARNING';

export interface RuleAnomaly {
  id: string;
  ruleId: string;
  ruleName: string;
  kind: RuleAnomalyKind;
  coveredByRuleId?: string;
  coveredByRuleName?: string;
  reason: string;
  severity: 'MEDIUM' | 'LOW';
}

export type EvaluationVerdict = 'VERIFIED_SAFE' | 'WAIVED' | 'MANUAL_REVIEW' | 'BLOCKED';

export interface EvaluationResult {
  framework: RegulatoryFrameworkId;
  verdict: EvaluationVerdict;
  totalRulesEvaluated: number;
  baselineRuleCount: number;
  proposedRuleCount: number;
  concurrentRuleCount: number;
  findings: SegmentationFinding[];
  anomalies: RuleAnomaly[];
  unknownReferences: UnknownReference[];
  reachablePairs: Array<{
    fromZoneId: string;
    toZoneId: string;
    hops: ReachabilityHop[];
    isNewInProposal: boolean;
    usesConcurrentRfc: boolean;
  }>;
  proofDigestSha256: string;
  evaluatedAt: string;
}

export interface ParsedRulesPayload {
  format: InputFormat;
  sourceLabel: string;
  zones: SecurityZone[];
  rules: NetworkRule[];
  unknownReferences: UnknownReference[];
  parseNotes: string[];
}

export interface CabWaiver {
  id: string;
  issueKey: string;
  findingId: string;
  approverAccountId: string;
  approverName: string;
  rationale: string;
  expiresAt: string;
  createdAt: string;
  proofDigestAtWaiver: string;
}

export interface RfcRecord {
  issueKey: string;
  projectKey: string;
  title: string;
  ownerTeam: string;
  framework: RegulatoryFrameworkId;
  sourceFormat: InputFormat;
  sourceLabel: string;
  zones: SecurityZone[];
  baselineRules: NetworkRule[];
  proposedRules: NetworkRule[];
  unknownReferences: UnknownReference[];
  waivers: CabWaiver[];
  lastVerdict: EvaluationVerdict;
  lastProofDigest: string;
  twgSyncedAt?: string;
  twgObjectId?: string;
  updatedAt: string;
}
