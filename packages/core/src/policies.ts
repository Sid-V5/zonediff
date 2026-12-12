import type { ForbiddenPathPolicy, RegulatoryFrameworkId } from './types';

export interface FrameworkPack {
  id: RegulatoryFrameworkId;
  name: string;
  sector: string;
  shortLabel: string;
  description: string;
  policies: ForbiddenPathPolicy[];
}

export const FRAMEWORK_PACKS: Record<RegulatoryFrameworkId, FrameworkPack> = {
  HIPAA_CLINICAL: {
    id: 'HIPAA_CLINICAL',
    name: 'HIPAA Clinical Network Segmentation',
    sector: 'Healthcare IT & Hospital Systems',
    shortLabel: 'HIPAA Clinical',
    description:
      'Enforces strict isolation between External/Partner DMZ or Corporate networks and Clinical EHR/PACS database zones (45 CFR 164.312).',
    policies: [
      {
        id: 'hipaa-ext-to-ehr',
        framework: 'HIPAA_CLINICAL',
        controlCode: 'HIPAA-164.312(a)',
        title: 'External/DMZ Isolation from Clinical Data Tier',
        description:
          'External networks, partner DMZs, and untrusted endpoints must have zero direct or transitive reachability into Restricted Clinical Data zones.',
        fromTiers: ['EXTERNAL', 'DMZ'],
        toTiers: ['RESTRICTED_DATA'],
        maxAllowedPrefixToRestricted: 28,
        disallowAnyPortToRestricted: true,
        severity: 'CRITICAL',
      },
      {
        id: 'hipaa-corp-to-ehr',
        framework: 'HIPAA_CLINICAL',
        controlCode: 'HIPAA-164.312(e)',
        title: 'Corporate LAN Isolation from Clinical Database Ports',
        description:
          'General corporate workstations must not directly or transitively reach clinical database ports (5432, 1433, 3306, 1521).',
        fromTiers: ['CORPORATE'],
        toTiers: ['RESTRICTED_DATA'],
        forbiddenPorts: ['5432', '1433', '3306', '1521'],
        maxAllowedPrefixToRestricted: 28,
        disallowAnyPortToRestricted: true,
        severity: 'HIGH',
      },
    ],
  },
  PCI_DSS_CDE: {
    id: 'PCI_DSS_CDE',
    name: 'PCI-DSS v4.0 Cardholder Data Environment (CDE)',
    sector: 'Banking, Payments & Financial Infrastructure',
    shortLabel: 'PCI-DSS CDE',
    description:
      'Enforces PCI-DSS Requirement 1.2 and 1.3 boundaries blocking direct or transitive untrusted reachability into Cardholder Data and HSM Vault zones.',
    policies: [
      {
        id: 'pci-untrusted-to-cde',
        framework: 'PCI_DSS_CDE',
        controlCode: 'PCI-DSS-1.3.1',
        title: 'Untrusted / DMZ Isolation from Cardholder Data Environment',
        description:
          'No inbound or transitive path may bridge External or DMZ networks directly into the PCI Cardholder Data Environment (CDE) or HSM Vault.',
        fromTiers: ['EXTERNAL', 'DMZ'],
        toTiers: ['RESTRICTED_DATA'],
        maxAllowedPrefixToRestricted: 28,
        disallowAnyPortToRestricted: true,
        severity: 'CRITICAL',
      },
      {
        id: 'pci-corp-to-cde',
        framework: 'PCI_DSS_CDE',
        controlCode: 'PCI-DSS-1.2.1',
        title: 'Corporate Network Boundary to CDE',
        description:
          'Corporate offices must not bypass segmented jump controls to reach CDE payment databases or settlement stores.',
        fromTiers: ['CORPORATE'],
        toTiers: ['RESTRICTED_DATA'],
        maxAllowedPrefixToRestricted: 28,
        disallowAnyPortToRestricted: true,
        severity: 'HIGH',
      },
    ],
  },
  PURDUE_OT: {
    id: 'PURDUE_OT',
    name: 'Purdue Model OT/IT Air-Gap (IEC 62443 / NERC CIP)',
    sector: 'Energy, Utilities & Industrial Control',
    shortLabel: 'Purdue OT/IT',
    description:
      'Blocks direct or transitive reachability from Enterprise IT, Corporate, or External zones into Level 0 to Level 2 SCADA/PLC and Safety Instrumented Systems.',
    policies: [
      {
        id: 'purdue-it-to-ot',
        framework: 'PURDUE_OT',
        controlCode: 'IEC-62443-3-3',
        title: 'IT/External to OT Control System Air-Gap',
        description:
          'External, DMZ, and Corporate IT networks must not reach OT Industrial Control (Level 0-2) zones directly or via multi-hop jump chains.',
        fromTiers: ['EXTERNAL', 'DMZ', 'CORPORATE'],
        toTiers: ['OT_INDUSTRIAL'],
        maxAllowedPrefixToRestricted: 28,
        disallowAnyPortToRestricted: true,
        severity: 'CRITICAL',
      },
      {
        id: 'purdue-app-to-ot',
        framework: 'PURDUE_OT',
        controlCode: 'NERC-CIP-005',
        title: 'Electronic Security Perimeter Strict Narrowing',
        description:
          'Any permitted historian or telemetry exchange into OT zones must use narrow host CIDRs (/28 or narrower) and explicit ports (never ANY).',
        fromTiers: ['APPLICATION'],
        toTiers: ['OT_INDUSTRIAL'],
        forbiddenPorts: ['22', '3389', '445'],
        maxAllowedPrefixToRestricted: 28,
        disallowAnyPortToRestricted: true,
        severity: 'HIGH',
      },
    ],
  },
  CUSTOM: {
    id: 'CUSTOM',
    name: 'Enterprise Zero-Trust Segmentation',
    sector: 'Regulated Enterprise IT & Public Sector',
    shortLabel: 'Zero-Trust',
    description:
      'General regulated enterprise boundary blocking untrusted reachability into Restricted Data and OT Industrial zones.',
    policies: [
      {
        id: 'custom-untrusted-to-critical',
        framework: 'CUSTOM',
        controlCode: 'ZT-SEG-01',
        title: 'Untrusted to Restricted Tier Isolation',
        description:
          'External and DMZ zones must not reach Restricted Data or OT Industrial zones directly or transitively.',
        fromTiers: ['EXTERNAL', 'DMZ'],
        toTiers: ['RESTRICTED_DATA', 'OT_INDUSTRIAL'],
        maxAllowedPrefixToRestricted: 28,
        disallowAnyPortToRestricted: true,
        severity: 'CRITICAL',
      },
    ],
  },
};

export function getPoliciesForFramework(framework: RegulatoryFrameworkId): ForbiddenPathPolicy[] {
  return (FRAMEWORK_PACKS[framework] ?? FRAMEWORK_PACKS.HIPAA_CLINICAL).policies;
}
