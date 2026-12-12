import type { NetworkRule, RegulatoryFrameworkId, SecurityZone } from './types';

export interface DemoScenarioBundle {
  id: string;
  title: string;
  organization: string;
  framework: RegulatoryFrameworkId;
  summary: string;
  zones: SecurityZone[];
  baselineRules: NetworkRule[];
  rfcs: Array<{
    keySuffix: string;
    summary: string;
    description: string;
    ownerTeam: string;
    sourceFormat: 'zonediff_json' | 'aws_sg_json' | 'terraform_plan_json' | 'firewall_csv';
    sourceLabel: string;
    proposedRules: NetworkRule[];
    rawSamplePayload?: string;
  }>;
}

export const HOSPITAL_HIPAA_ZONES: SecurityZone[] = [
  {
    id: 'partner_dmz',
    name: 'Partner DMZ',
    tier: 'DMZ',
    cidrs: ['203.0.113.0/24'],
    description: 'External insurer & claims clearinghouse partner ingress subnet.',
    ownerTeam: 'Integration Ops',
    sensitivity: 'INTERNAL',
  },
  {
    id: 'bastion_jump',
    name: 'Bastion Jump Tier',
    tier: 'DMZ',
    cidrs: ['10.10.2.0/24'],
    description: 'Segmented SSH/HTTPS proxy tier inside 10.10.0.0/16 shared VPC.',
    ownerTeam: 'Platform Security',
    sensitivity: 'INTERNAL',
  },
  {
    id: 'clinical_app',
    name: 'Clinical App Tier',
    tier: 'APPLICATION',
    cidrs: ['10.10.20.0/24'],
    description: 'HIPAA billing & clinical ETL worker nodes (10.10.20.14/32 primary ETL host).',
    ownerTeam: 'Clinical Data Platform',
    sensitivity: 'INTERNAL',
  },
  {
    id: 'corp_lan',
    name: 'Hospital Corp LAN',
    tier: 'CORPORATE',
    cidrs: ['10.50.0.0/16'],
    description: 'Nurse stations and administrative workstations.',
    ownerTeam: 'Enterprise IT',
    sensitivity: 'INTERNAL',
  },
  {
    id: 'ehr_db',
    name: 'EHR Patient DB',
    tier: 'RESTRICTED_DATA',
    cidrs: ['10.40.8.0/24'],
    description: 'Primary PostgreSQL Electronic Health Record database cluster (HIPAA 164.312).',
    ownerTeam: 'Health Data Engineering',
    sensitivity: 'RESTRICTED',
  },
  {
    id: 'pacs_archive',
    name: 'PACS Imaging Vault',
    tier: 'RESTRICTED_DATA',
    cidrs: ['10.40.12.0/24'],
    description: 'DICOM radiology imaging storage tier.',
    ownerTeam: 'Radiology Systems',
    sensitivity: 'RESTRICTED',
  },
];

export const HOSPITAL_BASELINE_RULES: NetworkRule[] = [
  {
    id: 'base-corp-app-443',
    name: 'Corp Workstations -> Clinical Web UI',
    priority: 10,
    action: 'ALLOW',
    sourceZoneId: 'corp_lan',
    destZoneId: 'clinical_app',
    sourceCidr: '10.50.0.0/16',
    destCidr: '10.10.20.10/32',
    protocol: 'tcp',
    portRange: '443',
    origin: 'BASELINE',
    ownerTeam: 'Enterprise IT',
    comment: 'Encrypted HTTPS clinician portal access',
    enabled: true,
  },
  {
    id: 'base-deny-dmz-pacs',
    name: 'Explicit Deny DMZ -> PACS Vault',
    priority: 20,
    action: 'DENY',
    sourceZoneId: 'partner_dmz',
    destZoneId: 'pacs_archive',
    sourceCidr: '203.0.113.0/24',
    destCidr: '10.40.12.0/24',
    protocol: 'any',
    portRange: 'any',
    origin: 'BASELINE',
    ownerTeam: 'Platform Security',
    comment: 'Hard HIPAA radiology boundary',
    enabled: true,
  },
  {
    id: 'base-app-pacs-dicom',
    name: 'Clinical Imaging Service -> PACS DICOM',
    priority: 30,
    action: 'ALLOW',
    sourceZoneId: 'clinical_app',
    destZoneId: 'pacs_archive',
    sourceCidr: '10.10.20.22/32',
    destCidr: '10.40.12.15/32',
    protocol: 'tcp',
    portRange: '11112',
    origin: 'BASELINE',
    ownerTeam: 'Radiology Systems',
    comment: 'Narrow host-to-host DICOM TLS feed',
    enabled: true,
  },
];

export const SAMPLE_AWS_PCI_SG_JSON = JSON.stringify(
  {
    SecurityGroups: [
      {
        GroupId: 'sg-pci-dmz-01',
        GroupName: 'Partner_Gateway_DMZ',
        Description: 'External card-network settlement partner gateway',
        Tags: [
          { Key: 'Zone', Value: 'Partner Gateway DMZ' },
          { Key: 'Cidr', Value: '198.51.100.0/24' },
        ],
        IpPermissions: [
          {
            IpProtocol: 'tcp',
            FromPort: 443,
            ToPort: 443,
            IpRanges: [{ CidrIp: '0.0.0.0/0', Description: 'Public TLS settlement ingress' }],
          },
        ],
      },
      {
        GroupId: 'sg-pci-app-02',
        GroupName: 'Settlement_App_Tier',
        Description: 'Payment orchestration microservices',
        Tags: [
          { Key: 'Zone', Value: 'Settlement App Tier' },
          { Key: 'Cidr', Value: '10.20.10.0/24' },
        ],
        IpPermissions: [
          {
            IpProtocol: 'tcp',
            FromPort: 8443,
            ToPort: 8443,
            UserIdGroupPairs: [{ GroupId: 'sg-pci-dmz-01', Description: 'DMZ Gateway -> Settlement App' }],
          },
        ],
      },
      {
        GroupId: 'sg-pci-cde-db',
        GroupName: 'CDE_Cardholder_DB',
        Description: 'PCI-DSS v4.0 Cardholder Data Environment PostgreSQL cluster',
        Tags: [
          { Key: 'Zone', Value: 'CDE Cardholder DB' },
          { Key: 'Cidr', Value: '10.90.4.0/24' },
        ],
        IpPermissions: [
          {
            IpProtocol: 'tcp',
            FromPort: 5432,
            ToPort: 5432,
            IpRanges: [
              {
                CidrIp: '10.20.0.0/16',
                Description: 'Overly broad VPC CIDR into CDE database',
              },
            ],
            PrefixListIds: [
              {
                PrefixListId: 'pl-09f8a12b34c567890',
                Description: 'Dynamic partner transit prefix list',
              },
            ],
          },
        ],
      },
    ],
  },
  null,
  2
);

export const SAMPLE_TERRAFORM_OT_PLAN_JSON = JSON.stringify(
  {
    format_version: '1.2',
    terraform_version: '1.9.5',
    resource_changes: [
      {
        address: 'aws_security_group.ot_historian_bridge',
        type: 'aws_security_group',
        name: 'ot_historian_bridge',
        change: {
          actions: ['update'],
          after: {
            name: 'OT_Historian_App',
            description: 'Level 3 Plant Historian telemetry relay',
            tags: { Zone: 'OT Historian App', Cidr: '10.70.3.0/24' },
            ingress: [
              {
                description: 'Enterprise IT reporting into Historian',
                from_port: 443,
                to_port: 443,
                protocol: 'tcp',
                cidr_blocks: ['10.50.0.0/16'],
                prefix_list_ids: [],
              },
            ],
          },
          after_unknown: {},
        },
      },
      {
        address: 'aws_security_group.scada_plc_l1',
        type: 'aws_security_group',
        name: 'scada_plc_l1',
        change: {
          actions: ['update'],
          after: {
            name: 'SCADA_PLC_Level1',
            description: 'Substation protection relay & PLC network (Purdue L1)',
            tags: { Zone: 'SCADA PLC Level1', Cidr: '10.70.1.0/24' },
            ingress: [
              {
                description: 'Broad plant subnet Modbus/TCP into PLC ring',
                from_port: 502,
                to_port: 502,
                protocol: 'tcp',
                cidr_blocks: ['10.70.0.0/16'],
                prefix_list_ids: [],
              },
            ],
          },
          after_unknown: {
            referenced_security_group_id: true,
          },
        },
      },
    ],
  },
  null,
  2
);

export const SAMPLE_PALO_ALTO_CSV = [
  'rule_id,priority,action,source_zone,source_cidr,dest_zone,dest_cidr,protocol,port,comment',
  'PAN-101,10,DENY,Partner DMZ,203.0.113.0/24,EHR Patient DB,10.40.8.0/24,tcp,5432,Explicit PCI/HIPAA block',
  'PAN-102,20,ALLOW,Partner DMZ,203.0.113.44/32,EHR Patient DB,10.40.8.20/32,tcp,5432,Shadowed vendor exception request',
  'PAN-103,30,ALLOW,Clinical App Tier,10.10.20.14/32,EHR Patient DB,10.40.8.20/32,tcp,5432,Narrow ETL worker host access',
  'PAN-104,40,ALLOW,Partner DMZ,203.0.113.10/32,Bastion Jump Tier,10.10.2.10/32,tcp,443,Partner SFTP gateway',
].join('\n');

export const DEMO_SCENARIOS: DemoScenarioBundle[] = [
  {
    id: 'northstar-hipaa-cab',
    title: 'Northstar Clinical Health (HIPAA Cross-RFC CAB)',
    organization: 'Northstar Clinical Health',
    framework: 'HIPAA_CLINICAL',
    summary:
      'Two concurrent Jira RFCs from Integration Ops and Clinical Data Platform each look safe in isolation, yet compose across 10.10.0.0/16 into a 2-hop Partner DMZ -> Bastion -> EHR Patient DB breach.',
    zones: HOSPITAL_HIPAA_ZONES,
    baselineRules: HOSPITAL_BASELINE_RULES,
    rfcs: [
      {
        keySuffix: 'RFC-A',
        summary: 'CHG: Allow Partner Clearinghouse HTTPS into Bastion Jump Host',
        description:
          'Integration Ops requests TCP/443 from Partner DMZ (203.0.113.0/24) to Bastion Jump Host (10.10.2.10/32) for overnight claims batches. Safe in isolation.',
        ownerTeam: 'Integration Ops',
        sourceFormat: 'zonediff_json',
        sourceLabel: 'rfc-partner-bastion.json',
        proposedRules: [
          {
            id: 'rfc-a-dmz-bastion',
            name: 'Partner DMZ -> Bastion Jump HTTPS',
            priority: 40,
            action: 'ALLOW',
            sourceZoneId: 'partner_dmz',
            destZoneId: 'bastion_jump',
            sourceCidr: '203.0.113.0/24',
            destCidr: '10.10.2.10/32',
            protocol: 'tcp',
            portRange: '443',
            origin: 'PROPOSED_RFC',
            ownerTeam: 'Integration Ops',
            comment: 'Claims clearinghouse SFTP/HTTPS ingestion jump',
            enabled: true,
          },
        ],
      },
      {
        keySuffix: 'RFC-B',
        summary: 'CHG: Open Billing ETL Postgres 5432 to EHR Patient DB',
        description:
          'Clinical Data Platform proposes allowing 10.10.0.0/16 -> EHR Patient DB (10.40.8.20/32) on TCP/5432, unintentionally overlapping Bastion Jump (10.10.2.10/32) and composing with Integration Ops RFC into a HIPAA 164.312 breach. Also includes a shadowed rule into PACS.',
        ownerTeam: 'Clinical Data Platform',
        sourceFormat: 'zonediff_json',
        sourceLabel: 'rfc-billing-etl-ehr.json',
        proposedRules: [
          {
            id: 'rfc-b-app-ehr-broad',
            name: 'Shared VPC 10.10/16 -> EHR Patient DB (5432)',
            priority: 50,
            action: 'ALLOW',
            sourceZoneId: 'clinical_app',
            destZoneId: 'ehr_db',
            sourceCidr: '10.10.0.0/16',
            destCidr: '10.40.8.20/32',
            protocol: 'tcp',
            portRange: '5432',
            origin: 'PROPOSED_RFC',
            ownerTeam: 'Clinical Data Platform',
            comment: 'ETL worker subnet access (intended for 10.10.20.14/32)',
            enabled: true,
          },
          {
            id: 'rfc-b-shadowed-pacs',
            name: 'Legacy Partner Read -> PACS Vault (Shadowed)',
            priority: 60,
            action: 'ALLOW',
            sourceZoneId: 'partner_dmz',
            destZoneId: 'pacs_archive',
            sourceCidr: '203.0.113.44/32',
            destCidr: '10.40.12.15/32',
            protocol: 'tcp',
            portRange: '11112',
            origin: 'PROPOSED_RFC',
            ownerTeam: 'Clinical Data Platform',
            comment: 'Silently shadowed by baseline priority-20 DENY rule',
            enabled: true,
          },
        ],
      },
      {
        keySuffix: 'RFC-C',
        summary: 'CHG: Verified Narrow Radiology Telemetry Rule (Clean Baseline)',
        description:
          'Radiology Systems requests a host-pinned /32 rule from Clinical App (10.10.20.25/32) to PACS Imaging Vault (10.40.12.15/32) on TCP/443. Passes HIPAA segmentation cleanly.',
        ownerTeam: 'Radiology Systems',
        sourceFormat: 'zonediff_json',
        sourceLabel: 'rfc-radiology-clean.json',
        proposedRules: [
          {
            id: 'rfc-c-clean-pacs',
            name: 'Radiology Telemetry -> PACS Health Endpoint',
            priority: 70,
            action: 'ALLOW',
            sourceZoneId: 'clinical_app',
            destZoneId: 'pacs_archive',
            sourceCidr: '10.10.20.25/32',
            destCidr: '10.40.12.15/32',
            protocol: 'tcp',
            portRange: '443',
            origin: 'PROPOSED_RFC',
            ownerTeam: 'Radiology Systems',
            comment: 'Strict /32 host-to-host TLS health check',
            enabled: true,
          },
        ],
      },
    ],
  },
];
