import { describe, expect, it } from 'vitest';
import {
  HOSPITAL_HIPAA_ZONES,
  SAMPLE_AWS_PCI_SG_JSON,
  SAMPLE_PALO_ALTO_CSV,
  SAMPLE_TERRAFORM_OT_PLAN_JSON,
} from '../src/fixtures';
import { detectAndParseNetworkConfig, parseCsvRows } from '../src/parsers';

describe('Real-world network configuration parsers', () => {
  it('parses AWS Security Group JSON including SG-to-SG pairs and fail-closed PrefixList references', () => {
    const parsed = detectAndParseNetworkConfig(
      SAMPLE_AWS_PCI_SG_JSON,
      'aws-pci-sg.json',
      [],
      'PROPOSED_RFC',
      'PCI-101'
    );
    expect(parsed.format).toBe('aws_sg_json');
    expect(parsed.rules.length).toBe(3);
    expect(parsed.zones.some((z) => z.tier === 'RESTRICTED_DATA')).toBe(true);
    expect(parsed.unknownReferences.length).toBe(1);
    expect(parsed.unknownReferences[0].token).toBe('pl-09f8a12b34c567890');
    expect(parsed.unknownReferences[0].severity).toBe('HIGH');
  });

  it('flags cross-account AWS SG refs and IPv6 ranges as UnknownReference', () => {
    const raw = JSON.stringify({
      SecurityGroups: [
        {
          GroupId: 'sg-target',
          GroupName: 'CDE_Vault',
          IpPermissions: [
            {
              IpProtocol: 'tcp',
              FromPort: 5432,
              ToPort: 5432,
              UserIdGroupPairs: [{ GroupId: 'sg-other-account-999' }],
              Ipv6Ranges: [{ CidrIpv6: '2001:db8::/32' }],
            },
          ],
        },
      ],
    });
    const parsed = detectAndParseNetworkConfig(raw, 'cross-account.json');
    expect(parsed.rules.length).toBe(0);
    expect(parsed.unknownReferences.map((u) => u.token).sort()).toEqual([
      '2001:db8::/32',
      'sg-other-account-999',
    ]);
  });

  it('parses Terraform plan JSON and flags after_unknown computed references fail-closed', () => {
    const parsed = detectAndParseNetworkConfig(
      SAMPLE_TERRAFORM_OT_PLAN_JSON,
      'tf-ot-plan.json',
      [],
      'PROPOSED_RFC',
      'OT-42'
    );
    expect(parsed.format).toBe('terraform_plan_json');
    expect(parsed.rules.length).toBe(2);
    expect(parsed.zones.some((z) => z.tier === 'OT_INDUSTRIAL')).toBe(true);
    expect(parsed.unknownReferences.length).toBe(1);
    expect(parsed.unknownReferences[0].token).toContain('referenced_security_group_id');
  });

  it('parses Azure and GCP Terraform firewall resources cleanly', () => {
    const tfMultiCloud = JSON.stringify({
      resource_changes: [
        {
          address: 'azurerm_network_security_rule.allow_db',
          type: 'azurerm_network_security_rule',
          name: 'allow_db',
          change: {
            actions: ['create'],
            after: {
              name: 'AllowAppToDB',
              access: 'Allow',
              priority: 120,
              protocol: 'Tcp',
              source_address_prefix: '10.10.20.14/32',
              destination_address_prefix: '10.40.8.20/32',
              destination_port_range: '5432',
              network_security_group_name: 'EHR_DB_NSG',
            },
          },
        },
        {
          address: 'azurerm_network_security_rule.service_tag',
          type: 'azurerm_network_security_rule',
          name: 'service_tag',
          change: {
            actions: ['create'],
            after: {
              name: 'AzureCloudTag',
              access: 'Allow',
              source_address_prefix: 'AzureCloud',
              destination_address_prefix: '10.40.8.20/32',
              destination_port_range: '443',
            },
          },
        },
        {
          address: 'google_compute_firewall.allow_web',
          type: 'google_compute_firewall',
          name: 'allow_web',
          change: {
            actions: ['create'],
            after: {
              name: 'allow-partner-web',
              priority: 500,
              source_ranges: ['203.0.113.0/24'],
              target_tags: ['Clinical_App'],
              allow: [{ protocol: 'tcp', ports: ['443'] }],
            },
          },
        },
      ],
    });
    const parsed = detectAndParseNetworkConfig(tfMultiCloud, 'multicloud.json', HOSPITAL_HIPAA_ZONES);
    expect(parsed.rules.length).toBe(2);
    expect(parsed.unknownReferences.length).toBe(1);
    expect(parsed.unknownReferences[0].token).toBe('AzureCloud');
  });

  it('parses Palo Alto / Fortinet firewall CSV including DENY precedence, quoted fields, and FQDN unknowns', () => {
    const parsed = detectAndParseNetworkConfig(
      SAMPLE_PALO_ALTO_CSV,
      'palo-alto.csv',
      HOSPITAL_HIPAA_ZONES,
      'PROPOSED_RFC',
      'CAB-7'
    );
    expect(parsed.format).toBe('firewall_csv');
    expect(parsed.rules.length).toBe(4);
    expect(parsed.rules[0].action).toBe('DENY');
    expect(parsed.rules[1].action).toBe('ALLOW');

    const csvWithDynamic = [
      '# Comment header',
      'rule_id,priority,action,source_zone,source_cidr,dest_zone,dest_cidr,protocol,port,comment',
      'R-1,10,ALLOW,Partner DMZ,edl-external-partners,EHR Patient DB,10.40.8.20/32,tcp,5432,"Quoted, comment"',
      'R-2,20,ALLOW,Clinical App Tier,10.10.20.14/32,EHR Patient DB,10.40.8.20/32,tcp,postgres-svc,Named service',
    ].join('\n');
    const parsedDyn = detectAndParseNetworkConfig(csvWithDynamic, 'dynamic.csv', HOSPITAL_HIPAA_ZONES);
    expect(parsedDyn.rules.length).toBe(0);
    expect(parsedDyn.unknownReferences.length).toBe(2);
    expect(parsedDyn.unknownReferences[0].token).toBe('edl-external-partners');
    expect(parsedDyn.unknownReferences[1].token).toBe('postgres-svc');
  });

  it('handles RFC 4180 quoted commas in CSV rows', () => {
    const rows = parseCsvRows('a,b,c\n1,"hello, ""world""",3\n');
    expect(rows).toEqual([
      ['a', 'b', 'c'],
      ['1', 'hello, "world"', '3'],
    ]);
  });

  it('throws clear errors on empty or invalid JSON payloads', () => {
    expect(() => detectAndParseNetworkConfig('   ', 'empty.json')).toThrow();
    expect(() => detectAndParseNetworkConfig('{bad json', 'bad.json')).toThrow();
    expect(() => detectAndParseNetworkConfig('{"foo":"bar"}', 'unknown.json')).toThrow();
  });
});
