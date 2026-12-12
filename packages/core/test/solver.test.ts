import { describe, expect, it } from 'vitest';
import {
  DEMO_SCENARIOS,
  HOSPITAL_BASELINE_RULES,
  HOSPITAL_HIPAA_ZONES,
  SAMPLE_AWS_PCI_SG_JSON,
  SAMPLE_PALO_ALTO_CSV,
  SAMPLE_TERRAFORM_OT_PLAN_JSON,
} from '../src/fixtures';
import { detectAndParseNetworkConfig } from '../src/parsers';
import { detectRuleAnomalies, evaluateSegmentation } from '../src/solver';
import type { CabWaiver, NetworkRule } from '../src/types';

describe('Multi-hop segmentation, shadowing, and cross-RFC compositional solver', () => {
  const hospital = DEMO_SCENARIOS[0];
  const rfcARule: NetworkRule = {
    ...hospital.rfcs[0].proposedRules[0],
    rfcIssueKey: 'CAB-12',
    origin: 'CONCURRENT_RFC',
  };
  const rfcBRules: NetworkRule[] = hospital.rfcs[1].proposedRules.map((r) => ({
    ...r,
    rfcIssueKey: 'CAB-14',
    origin: 'PROPOSED_RFC',
  }));

  it('proves RFC-A (Partner DMZ -> Bastion) is VERIFIED_SAFE in isolation', () => {
    const res = evaluateSegmentation({
      framework: 'HIPAA_CLINICAL',
      zones: HOSPITAL_HIPAA_ZONES,
      baselineRules: HOSPITAL_BASELINE_RULES,
      proposedRules: [{ ...rfcARule, origin: 'PROPOSED_RFC' }],
    });
    expect(res.verdict).toBe('VERIFIED_SAFE');
    expect(res.findings).toHaveLength(0);
  });

  it('detects CROSS_RFC_COMPOSITIONAL_BREACH when RFC-A and RFC-B combine across 10.10.0.0/16', () => {
    const res = evaluateSegmentation({
      framework: 'HIPAA_CLINICAL',
      zones: HOSPITAL_HIPAA_ZONES,
      baselineRules: HOSPITAL_BASELINE_RULES,
      proposedRules: rfcBRules,
      concurrentRules: [rfcARule],
    });

    expect(res.verdict).toBe('BLOCKED');
    const comp = res.findings.find((f) => f.kind === 'CROSS_RFC_COMPOSITIONAL_BREACH');
    expect(comp).toBeDefined();
    expect(comp!.involvedRfcKeys.sort()).toEqual(['CAB-12', 'CAB-14']);
    expect(comp!.pathZoneIds).toEqual(['partner_dmz', 'bastion_jump', 'ehr_db']);
    expect(comp!.isCompositional).toBe(true);
    expect(comp!.isMultiHop).toBe(true);
    expect(comp!.suggestedPatch?.field).toBe('sourceCidr');

    // Also catches overly broad /16 CIDR into EHR Patient DB
    expect(res.findings.some((f) => f.kind === 'OVERLY_BROAD_CIDR')).toBe(true);

    // Also catches shadowed legacy rule blocked by priority-20 DENY
    expect(res.anomalies.some((a) => a.kind === 'SHADOWED_BY_DENY' && a.ruleId === 'rfc-b-shadowed-pacs')).toBe(
      true
    );
  });

  it('flips verdict from BLOCKED to VERIFIED_SAFE when inline CIDR patch narrows 10.10.0.0/16 to 10.10.20.14/32', () => {
    const patchedRfcB = rfcBRules.map((r) =>
      r.id === 'rfc-b-app-ehr-broad' ? { ...r, sourceCidr: '10.10.20.14/32' } : r
    );
    const res = evaluateSegmentation({
      framework: 'HIPAA_CLINICAL',
      zones: HOSPITAL_HIPAA_ZONES,
      baselineRules: HOSPITAL_BASELINE_RULES,
      proposedRules: patchedRfcB,
      concurrentRules: [rfcARule],
    });

    expect(res.verdict).toBe('VERIFIED_SAFE');
    expect(res.findings).toHaveLength(0);
    // Shadowed rule anomaly is still surfaced as informational hygiene
    expect(res.anomalies.some((a) => a.kind === 'SHADOWED_BY_DENY')).toBe(true);
  });

  it('honors first-match DENY precedence so shadowed ALLOW rules do not create false-positive breaches', () => {
    const parsed = detectAndParseNetworkConfig(
      SAMPLE_PALO_ALTO_CSV,
      'palo-alto.csv',
      HOSPITAL_HIPAA_ZONES,
      'PROPOSED_RFC',
      'CAB-99'
    );
    const res = evaluateSegmentation({
      framework: 'HIPAA_CLINICAL',
      zones: parsed.zones,
      baselineRules: [],
      proposedRules: parsed.rules,
    });
    // PAN-102 (ALLOW Partner DMZ -> EHR DB) is shadowed by PAN-101 (DENY priority 10)
    expect(res.anomalies.some((a) => a.ruleId === 'PAN-102' && a.kind === 'SHADOWED_BY_DENY')).toBe(true);
    expect(res.findings).toHaveLength(0);
    expect(res.verdict).toBe('VERIFIED_SAFE');
  });

  it('detects redundant and subsumed ALLOW rules cleanly', () => {
    const rules: NetworkRule[] = [
      {
        id: 'r1',
        name: 'Broad App HTTPS',
        priority: 10,
        action: 'ALLOW',
        sourceZoneId: 'corp_lan',
        destZoneId: 'clinical_app',
        sourceCidr: '10.50.0.0/16',
        destCidr: '10.10.20.0/24',
        protocol: 'tcp',
        portRange: '443',
        origin: 'BASELINE',
      },
      {
        id: 'r2',
        name: 'Exact duplicate',
        priority: 20,
        action: 'ALLOW',
        sourceZoneId: 'corp_lan',
        destZoneId: 'clinical_app',
        sourceCidr: '10.50.0.0/16',
        destCidr: '10.10.20.0/24',
        protocol: 'tcp',
        portRange: '443',
        origin: 'PROPOSED_RFC',
      },
      {
        id: 'r3',
        name: 'Narrower subsumed host',
        priority: 30,
        action: 'ALLOW',
        sourceZoneId: 'corp_lan',
        destZoneId: 'clinical_app',
        sourceCidr: '10.50.1.5/32',
        destCidr: '10.10.20.10/32',
        protocol: 'tcp',
        portRange: '443',
        origin: 'PROPOSED_RFC',
      },
    ];
    const { anomalies } = detectRuleAnomalies(rules, HOSPITAL_HIPAA_ZONES);
    expect(anomalies.some((a) => a.ruleId === 'r2' && a.kind === 'REDUNDANT_RULE')).toBe(true);
    expect(anomalies.some((a) => a.ruleId === 'r3' && a.kind === 'SHADOWED_BY_ALLOW')).toBe(true);
  });

  it('catches multi-hop PCI-DSS breach and fails closed on AWS prefix list', () => {
    const parsed = detectAndParseNetworkConfig(SAMPLE_AWS_PCI_SG_JSON, 'pci.json', [], 'PROPOSED_RFC', 'PCI-1');
    const res = evaluateSegmentation({
      framework: 'PCI_DSS_CDE',
      zones: parsed.zones,
      baselineRules: [],
      proposedRules: parsed.rules,
      unknownReferences: parsed.unknownReferences,
    });
    expect(res.verdict).toBe('BLOCKED');
    expect(res.findings.some((f) => f.kind === 'TRANSITIVE_MULTI_HOP_BREACH')).toBe(true);
    expect(res.unknownReferences).toHaveLength(1);
  });

  it('catches Purdue OT/IT breach and fails closed on Terraform computed reference', () => {
    const parsed = detectAndParseNetworkConfig(
      SAMPLE_TERRAFORM_OT_PLAN_JSON,
      'ot-plan.json',
      [],
      'PROPOSED_RFC',
      'OT-9'
    );
    const res = evaluateSegmentation({
      framework: 'PURDUE_OT',
      zones: parsed.zones,
      baselineRules: [],
      proposedRules: parsed.rules,
      unknownReferences: parsed.unknownReferences,
    });
    expect(res.verdict).toBe('BLOCKED');
    expect(res.findings.some((f) => f.controlCode === 'IEC-62443-3-3')).toBe(true);
    expect(res.unknownReferences).toHaveLength(1);
  });

  it('returns MANUAL_REVIEW (fail-closed) when zero findings exist but an unknown reference remains', () => {
    const res = evaluateSegmentation({
      framework: 'HIPAA_CLINICAL',
      zones: HOSPITAL_HIPAA_ZONES,
      baselineRules: HOSPITAL_BASELINE_RULES,
      proposedRules: [],
      unknownReferences: [
        {
          id: 'unk-1',
          ruleId: 'r-1',
          token: 'pl-123456',
          reason: 'Dynamic prefix list',
          severity: 'HIGH',
        },
      ],
    });
    expect(res.findings).toHaveLength(0);
    expect(res.verdict).toBe('MANUAL_REVIEW');
  });

  it('binds CAB waivers cryptographically to proofDigestSha256 and invalidates on silent rule edits or expiry', () => {
    const initial = evaluateSegmentation({
      framework: 'HIPAA_CLINICAL',
      zones: HOSPITAL_HIPAA_ZONES,
      baselineRules: HOSPITAL_BASELINE_RULES,
      proposedRules: rfcBRules,
      concurrentRules: [rfcARule],
      evaluatedAt: '2026-12-13T10:00:00.000Z',
    });
    expect(initial.verdict).toBe('BLOCKED');

    const waivers: CabWaiver[] = initial.findings.map((f, idx) => ({
      id: `w-${idx}`,
      issueKey: 'CAB-14',
      findingId: f.id,
      approverAccountId: 'acct-sec-lead',
      approverName: 'Security Lead',
      rationale: 'Temporary emergency migration window',
      expiresAt: '2026-12-20T00:00:00.000Z',
      createdAt: '2026-12-13T10:01:00.000Z',
      proofDigestAtWaiver: initial.proofDigestSha256,
    }));

    const waived = evaluateSegmentation({
      framework: 'HIPAA_CLINICAL',
      zones: HOSPITAL_HIPAA_ZONES,
      baselineRules: HOSPITAL_BASELINE_RULES,
      proposedRules: rfcBRules,
      concurrentRules: [rfcARule],
      waivers,
      evaluatedAt: '2026-12-13T10:05:00.000Z',
    });
    expect(waived.verdict).toBe('WAIVED');

    // Silent post-waiver edit (opening port 5432 -> any) must immediately invalidate waiver!
    const tamperedRules = rfcBRules.map((r) =>
      r.id === 'rfc-b-app-ehr-broad' ? { ...r, portRange: 'any' } : r
    );
    const tampered = evaluateSegmentation({
      framework: 'HIPAA_CLINICAL',
      zones: HOSPITAL_HIPAA_ZONES,
      baselineRules: HOSPITAL_BASELINE_RULES,
      proposedRules: tamperedRules,
      concurrentRules: [rfcARule],
      waivers,
      evaluatedAt: '2026-12-13T10:10:00.000Z',
    });
    expect(tampered.proofDigestSha256).not.toBe(initial.proofDigestSha256);
    expect(tampered.verdict).toBe('BLOCKED');

    // Expired waiver must also flip back to BLOCKED
    const expired = evaluateSegmentation({
      framework: 'HIPAA_CLINICAL',
      zones: HOSPITAL_HIPAA_ZONES,
      baselineRules: HOSPITAL_BASELINE_RULES,
      proposedRules: rfcBRules,
      concurrentRules: [rfcARule],
      waivers,
      evaluatedAt: '2026-12-25T00:00:00.000Z',
    });
    expect(expired.verdict).toBe('BLOCKED');
  });

  it('catches unrestricted ANY port targeting restricted data zones', () => {
    const anyPortRule: NetworkRule = {
      id: 'any-port-1',
      name: 'Broad Port ETL',
      priority: 50,
      action: 'ALLOW',
      sourceZoneId: 'clinical_app',
      destZoneId: 'ehr_db',
      sourceCidr: '10.10.20.14/32',
      destCidr: '10.40.8.20/32',
      protocol: 'tcp',
      portRange: 'any',
      origin: 'PROPOSED_RFC',
      rfcIssueKey: 'CAB-50',
    };
    const res = evaluateSegmentation({
      framework: 'HIPAA_CLINICAL',
      zones: HOSPITAL_HIPAA_ZONES,
      baselineRules: HOSPITAL_BASELINE_RULES,
      proposedRules: [anyPortRule],
    });
    expect(res.verdict).toBe('BLOCKED');
    expect(res.findings.some((f) => f.kind === 'UNRESTRICTED_PORT_TO_CRITICAL_ZONE')).toBe(true);
  });

  it('keeps an unrelated clean RFC (CAB-15) VERIFIED_SAFE even while sibling RFCs CAB-12 + CAB-14 collide', () => {
    const cleanRule: NetworkRule = {
      ...hospital.rfcs[2].proposedRules[0],
      rfcIssueKey: 'CAB-15',
      origin: 'PROPOSED_RFC',
    };
    const siblingBreachRules: NetworkRule[] = [
      rfcARule,
      ...rfcBRules.map((r) => ({ ...r, origin: 'CONCURRENT_RFC' as const })),
    ];
    const res = evaluateSegmentation({
      framework: 'HIPAA_CLINICAL',
      zones: HOSPITAL_HIPAA_ZONES,
      baselineRules: HOSPITAL_BASELINE_RULES,
      proposedRules: [cleanRule],
      concurrentRules: siblingBreachRules,
    });
    expect(res.verdict).toBe('VERIFIED_SAFE');
    expect(res.findings).toHaveLength(0);
  });
});
