import { describe, expect, it } from 'vitest';
import {
  HOSPITAL_BASELINE_RULES,
  HOSPITAL_HIPAA_ZONES,
  buildCabProofMarkdown,
  buildTeamworkGraphDocumentText,
  evaluateSegmentation,
} from '../src/index';
import type { NetworkRule, SecurityZone } from '../src/types';

describe('Solver edge cases, cycle resistance, CIDR continuity, and proof reporting', () => {
  it('terminates cleanly on cyclic topologies and catches 3-hop transitive chains', () => {
    const zones: SecurityZone[] = [
      { id: 'ext', name: 'External', tier: 'EXTERNAL', cidrs: ['198.51.100.0/24'], description: '', sensitivity: 'PUBLIC' },
      { id: 'dmz', name: 'DMZ Proxy', tier: 'DMZ', cidrs: ['10.1.0.0/24'], description: '', sensitivity: 'INTERNAL' },
      { id: 'app1', name: 'App A', tier: 'APPLICATION', cidrs: ['10.2.0.0/24'], description: '', sensitivity: 'INTERNAL' },
      { id: 'app2', name: 'App B', tier: 'APPLICATION', cidrs: ['10.3.0.0/24'], description: '', sensitivity: 'INTERNAL' },
      { id: 'db', name: 'Cardholder DB', tier: 'RESTRICTED_DATA', cidrs: ['10.9.0.0/24'], description: '', sensitivity: 'RESTRICTED' },
    ];

    const rules: NetworkRule[] = [
      { id: 'c1', name: 'Ext->DMZ', priority: 10, action: 'ALLOW', sourceZoneId: 'ext', destZoneId: 'dmz', sourceCidr: '198.51.100.0/24', destCidr: '10.1.0.10/32', protocol: 'tcp', portRange: '443', origin: 'BASELINE' },
      { id: 'c2', name: 'DMZ->AppA', priority: 20, action: 'ALLOW', sourceZoneId: 'dmz', destZoneId: 'app1', sourceCidr: '10.1.0.10/32', destCidr: '10.2.0.10/32', protocol: 'tcp', portRange: '8443', origin: 'BASELINE' },
      { id: 'c3', name: 'AppA->DMZ cycle', priority: 25, action: 'ALLOW', sourceZoneId: 'app1', destZoneId: 'dmz', sourceCidr: '10.2.0.10/32', destCidr: '10.1.0.10/32', protocol: 'tcp', portRange: '8443', origin: 'BASELINE' },
      { id: 'c4', name: 'AppA->AppB', priority: 30, action: 'ALLOW', sourceZoneId: 'app1', destZoneId: 'app2', sourceCidr: '10.2.0.10/32', destCidr: '10.3.0.10/32', protocol: 'tcp', portRange: '8080', origin: 'PROPOSED_RFC', rfcIssueKey: 'PCI-22' },
      { id: 'c5', name: 'AppB->DB', priority: 40, action: 'ALLOW', sourceZoneId: 'app2', destZoneId: 'db', sourceCidr: '10.3.0.10/32', destCidr: '10.9.0.5/32', protocol: 'tcp', portRange: '5432', origin: 'BASELINE' },
    ];

    const res = evaluateSegmentation({
      framework: 'PCI_DSS_CDE',
      zones,
      baselineRules: rules.filter((r) => r.origin === 'BASELINE'),
      proposedRules: rules.filter((r) => r.origin === 'PROPOSED_RFC'),
    });

    expect(res.verdict).toBe('BLOCKED');
    const breach = res.findings.find((f) => f.pathZoneIds[0] === 'ext');
    expect(breach).toBeDefined();
    expect(breach!.pathZoneIds).toEqual(['ext', 'dmz', 'app1', 'app2', 'db']);
    expect(breach!.hops.length).toBe(4);
  });

  it('does NOT report a false transitive hop when hop 1 dest host is disjoint from hop 2 source host inside same zone', () => {
    const rules: NetworkRule[] = [
      {
        id: 'hop1',
        name: 'Partner DMZ -> Clinical Web Host (.10)',
        priority: 10,
        action: 'ALLOW',
        sourceZoneId: 'partner_dmz',
        destZoneId: 'clinical_app',
        sourceCidr: '203.0.113.0/24',
        destCidr: '10.10.20.10/32',
        protocol: 'tcp',
        portRange: '443',
        origin: 'CONCURRENT_RFC',
        rfcIssueKey: 'CAB-1',
      },
      {
        id: 'hop2',
        name: 'Isolated ETL Host (.99) -> EHR DB',
        priority: 20,
        action: 'ALLOW',
        sourceZoneId: 'clinical_app',
        destZoneId: 'ehr_db',
        sourceCidr: '10.10.20.99/32',
        destCidr: '10.40.8.20/32',
        protocol: 'tcp',
        portRange: '5432',
        origin: 'PROPOSED_RFC',
        rfcIssueKey: 'CAB-2',
      },
    ];

    const res = evaluateSegmentation({
      framework: 'HIPAA_CLINICAL',
      zones: HOSPITAL_HIPAA_ZONES,
      baselineRules: [],
      proposedRules: [rules[1]],
      concurrentRules: [rules[0]],
    });

    // 10.10.20.10/32 and 10.10.20.99/32 are disjoint hosts -> NO transitive path from Partner DMZ to EHR DB!
    expect(res.verdict).toBe('VERIFIED_SAFE');
    expect(res.findings).toHaveLength(0);
  });

  it('ignores disabled rules cleanly during simulation', () => {
    const disabledBreach: NetworkRule = {
      id: 'dis-1',
      name: 'Disabled Direct Breach',
      priority: 10,
      action: 'ALLOW',
      sourceZoneId: 'partner_dmz',
      destZoneId: 'ehr_db',
      sourceCidr: '203.0.113.0/24',
      destCidr: '10.40.8.20/32',
      protocol: 'tcp',
      portRange: '5432',
      origin: 'PROPOSED_RFC',
      enabled: false,
    };

    const res = evaluateSegmentation({
      framework: 'HIPAA_CLINICAL',
      zones: HOSPITAL_HIPAA_ZONES,
      baselineRules: HOSPITAL_BASELINE_RULES,
      proposedRules: [disabledBreach],
    });
    expect(res.verdict).toBe('VERIFIED_SAFE');
  });

  it('generates verifiable Markdown CAB proof reports and Teamwork Graph index text', () => {
    const proposed: NetworkRule[] = [
      {
        id: 'r-proof',
        name: 'Broad VPC to EHR',
        priority: 50,
        action: 'ALLOW',
        sourceZoneId: 'clinical_app',
        destZoneId: 'ehr_db',
        sourceCidr: '10.10.0.0/16',
        destCidr: '10.40.8.20/32',
        protocol: 'tcp',
        portRange: '5432',
        origin: 'PROPOSED_RFC',
        rfcIssueKey: 'CAB-14',
      },
    ];
    const evaluation = evaluateSegmentation({
      framework: 'HIPAA_CLINICAL',
      zones: HOSPITAL_HIPAA_ZONES,
      baselineRules: HOSPITAL_BASELINE_RULES,
      proposedRules: proposed,
    });
    const md = buildCabProofMarkdown({
      issueKey: 'CAB-14',
      issueTitle: 'Open Billing ETL to EHR',
      ownerTeam: 'Clinical Data Platform',
      sourceLabel: 'rfc-billing-etl.json',
      zones: HOSPITAL_HIPAA_ZONES,
      proposedRules: proposed,
      concurrentRfcKeys: ['CAB-12'],
      evaluation,
      waivers: [],
    });
    expect(md).toContain('# ZoneDiff CAB Segmentation Proof: CAB-14');
    expect(md).toContain(evaluation.proofDigestSha256);
    expect(md).toContain('`BLOCKED`');
    expect(md).toContain('CAB-12');

    const twgDoc = buildTeamworkGraphDocumentText({
      issueKey: 'CAB-14',
      issueTitle: 'Open Billing ETL to EHR',
      ownerTeam: 'Clinical Data Platform',
      sourceLabel: 'rfc-billing-etl.json',
      zones: HOSPITAL_HIPAA_ZONES,
      proposedRules: proposed,
      concurrentRfcKeys: ['CAB-12'],
      evaluation,
      waivers: [],
    });
    expect(twgDoc.summary).toContain('CAB-14');
    expect(twgDoc.extractedText).toContain('EHR Patient DB');
  });
});
