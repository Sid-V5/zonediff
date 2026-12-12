import { matchZoneByCidr, normalizeProtocol, parseCidr, parsePortRange } from './cidr';
import type {
  InputFormat,
  NetworkRule,
  ParsedRulesPayload,
  Protocol,
  RuleAction,
  RuleOrigin,
  SecurityZone,
  UnknownReference,
  ZoneTier,
} from './types';

function slugify(value: string): string {
  const s = value
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return s || 'zone_unknown';
}

export function inferZoneTier(name: string, cidr?: string): ZoneTier {
  const lower = name.toLowerCase();
  if (/(0\.0\.0\.0\/0|internet|public|external|untrusted|wan)/.test(lower) || cidr === '0.0.0.0/0') {
    return 'EXTERNAL';
  }
  if (/(scada|plc|ot_|_ot\b|\bot\b|sis|ics|hmi|substation|rtu|purdue_l[012])/.test(lower)) {
    return 'OT_INDUSTRIAL';
  }
  if (/(ehr|cde|cardholder|vault|hsm|patient|clinical_db|payment_db|restricted|pacs|ledger_db|core_db|\bdb\b|database|postgres|rds)/.test(lower)) {
    return 'RESTRICTED_DATA';
  }
  if (/(dmz|partner|bastion|jump|ingress|edge|proxy|alb|gateway)/.test(lower)) {
    return 'DMZ';
  }
  if (/(corp|office|workstation|vpn|employee|lan|enterprise_it|it_network)/.test(lower)) {
    return 'CORPORATE';
  }
  return 'APPLICATION';
}

function tierSensitivity(tier: ZoneTier): SecurityZone['sensitivity'] {
  switch (tier) {
    case 'EXTERNAL':
      return 'PUBLIC';
    case 'DMZ':
    case 'CORPORATE':
    case 'APPLICATION':
      return 'INTERNAL';
    case 'RESTRICTED_DATA':
      return 'RESTRICTED';
    case 'OT_INDUSTRIAL':
      return 'CRITICAL';
  }
}

function ensureZone(
  zonesMap: Map<string, SecurityZone>,
  idOrName: string,
  hintCidr?: string,
  description?: string
): SecurityZone {
  const exactById = zonesMap.get(idOrName);
  if (exactById) {
    if (hintCidr && !exactById.cidrs.includes(hintCidr)) {
      exactById.cidrs.push(hintCidr);
    }
    return exactById;
  }

  const slug = slugify(idOrName);
  for (const existing of zonesMap.values()) {
    if (slugify(existing.id) === slug || slugify(existing.name) === slug) {
      if (hintCidr && !existing.cidrs.includes(hintCidr)) {
        existing.cidrs.push(hintCidr);
      }
      return existing;
    }
  }

  const tier = inferZoneTier(idOrName, hintCidr);
  const created: SecurityZone = {
    id: slug,
    name: idOrName.trim() || slug,
    tier,
    cidrs: hintCidr ? [hintCidr] : [],
    description: description ?? `Imported ${tier.toLowerCase().replace('_', ' ')} zone`,
    sensitivity: tierSensitivity(tier),
  };
  zonesMap.set(created.id, created);
  return created;
}

function resolveZoneForCidr(
  zonesMap: Map<string, SecurityZone>,
  cidrStr: string,
  fallbackName: string
): SecurityZone {
  const parsed = parseCidr(cidrStr);
  if (parsed) {
    if (parsed.canonical === '0.0.0.0/0') {
      return ensureZone(zonesMap, 'External Internet', '0.0.0.0/0', 'Public untrusted internet space (0.0.0.0/0)');
    }
    const matchedId = matchZoneByCidr(parsed, Array.from(zonesMap.values()));
    if (matchedId) {
      const found = zonesMap.get(matchedId);
      if (found) return found;
    }
  }
  return ensureZone(zonesMap, fallbackName, parsed?.canonical);
}

function formatPortFromAws(fromPort?: number, toPort?: number, protocol?: Protocol): string {
  if (protocol === 'any' || protocol === 'icmp') return 'any';
  if (fromPort === undefined || fromPort === null || fromPort < 0) return 'any';
  const end = toPort === undefined || toPort === null || toPort < 0 ? fromPort : toPort;
  if (fromPort === 0 && end === 65535) return 'any';
  return fromPort === end ? String(fromPort) : `${fromPort}-${end}`;
}

export function parseCsvRows(rawCsv: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < rawCsv.length; i++) {
    const ch = rawCsv[i];
    if (inQuotes) {
      if (ch === '"') {
        if (rawCsv[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field.trim());
      field = '';
    } else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && rawCsv[i + 1] === '\n') i++;
      row.push(field.trim());
      if (row.some((cell) => cell.length > 0)) {
        rows.push(row);
      }
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }
  row.push(field.trim());
  if (row.some((cell) => cell.length > 0)) {
    rows.push(row);
  }
  return rows;
}

interface AwsSgPermission {
  IpProtocol?: string;
  FromPort?: number;
  ToPort?: number;
  IpRanges?: Array<{ CidrIp?: string; Description?: string }>;
  Ipv6Ranges?: Array<{ CidrIpv6?: string; Description?: string }>;
  PrefixListIds?: Array<{ PrefixListId?: string; Description?: string }>;
  UserIdGroupPairs?: Array<{ GroupId?: string; Description?: string; UserId?: string }>;
}

interface AwsSecurityGroup {
  GroupId?: string;
  GroupName?: string;
  Description?: string;
  Tags?: Array<{ Key?: string; Value?: string }>;
  IpPermissions?: AwsSgPermission[];
  IpPermissionsEgress?: AwsSgPermission[];
}

export function parseAwsSecurityGroupsJson(
  obj: { SecurityGroups?: AwsSecurityGroup[] },
  sourceLabel: string,
  existingZones: SecurityZone[] = [],
  origin: RuleOrigin = 'PROPOSED_RFC',
  rfcIssueKey?: string
): ParsedRulesPayload {
  const zonesMap = new Map<string, SecurityZone>(
    existingZones.map((z) => [z.id, { ...z, cidrs: [...z.cidrs] }])
  );
  const sgIdToZone = new Map<string, SecurityZone>();
  const rules: NetworkRule[] = [];
  const unknownReferences: UnknownReference[] = [];
  const parseNotes: string[] = [];

  const groups = obj.SecurityGroups ?? [];
  for (const sg of groups) {
    const tagCidr = sg.Tags?.find((t) => /^(cidr|subnet|network)$/i.test(t.Key ?? ''))?.Value;
    const tagZone = sg.Tags?.find((t) => /^(zone|tier)$/i.test(t.Key ?? ''))?.Value;
    const label = tagZone || sg.GroupName || sg.GroupId || 'aws_sg';
    const zone = ensureZone(zonesMap, label, tagCidr, sg.Description || `AWS Security Group ${sg.GroupId ?? ''}`);
    if (sg.GroupId) {
      sgIdToZone.set(sg.GroupId, zone);
    }
  }

  let seq = 1;
  for (const sg of groups) {
    const targetZone =
      (sg.GroupId && sgIdToZone.get(sg.GroupId)) ||
      ensureZone(zonesMap, sg.GroupName || sg.GroupId || 'aws_sg');
    const targetCidr = targetZone.cidrs[0] ?? '10.0.0.0/24';

    for (const perm of sg.IpPermissions ?? []) {
      const protocol = normalizeProtocol(perm.IpProtocol) ?? 'any';
      const portRange = formatPortFromAws(perm.FromPort, perm.ToPort, protocol);

      for (const ipRange of perm.IpRanges ?? []) {
        const cidrRaw = ipRange.CidrIp?.trim() ?? '';
        const parsed = parseCidr(cidrRaw);
        const ruleId = `aws-ing-${seq++}`;
        if (!parsed) {
          unknownReferences.push({
            id: `unk-${ruleId}`,
            ruleId,
            rfcIssueKey,
            token: cidrRaw || '(empty CIDR)',
            reason: `Unparseable IPv4 CIDR in AWS Security Group ${sg.GroupName ?? sg.GroupId ?? ''}`,
            severity: 'HIGH',
          });
          continue;
        }
        const srcZone = resolveZoneForCidr(zonesMap, parsed.canonical, `CIDR ${parsed.canonical}`);
        rules.push({
          id: ruleId,
          name: ipRange.Description || `${srcZone.name} -> ${targetZone.name} (${protocol}/${portRange})`,
          priority: 100 + seq,
          action: 'ALLOW',
          sourceZoneId: srcZone.id,
          destZoneId: targetZone.id,
          sourceCidr: parsed.canonical,
          destCidr: targetCidr,
          protocol,
          portRange,
          origin,
          rfcIssueKey,
          comment: ipRange.Description,
          enabled: true,
        });
      }

      for (const pair of perm.UserIdGroupPairs ?? []) {
        const ruleId = `aws-sgref-${seq++}`;
        const refId = pair.GroupId ?? '(missing GroupId)';
        const refZone = pair.GroupId ? sgIdToZone.get(pair.GroupId) : undefined;
        if (!refZone) {
          unknownReferences.push({
            id: `unk-${ruleId}`,
            ruleId,
            rfcIssueKey,
            token: refId,
            reason: `External or cross-account Security Group reference (${refId}) is not in the uploaded topology; requires manual CAB inspection.`,
            severity: 'HIGH',
          });
          continue;
        }
        rules.push({
          id: ruleId,
          name: pair.Description || `${refZone.name} -> ${targetZone.name} (${protocol}/${portRange})`,
          priority: 100 + seq,
          action: 'ALLOW',
          sourceZoneId: refZone.id,
          destZoneId: targetZone.id,
          sourceCidr: refZone.cidrs[0] ?? '10.0.0.0/24',
          destCidr: targetCidr,
          protocol,
          portRange,
          origin,
          rfcIssueKey,
          comment: pair.Description,
          enabled: true,
        });
      }

      for (const pl of perm.PrefixListIds ?? []) {
        const ruleId = `aws-pl-${seq++}`;
        unknownReferences.push({
          id: `unk-${ruleId}`,
          ruleId,
          rfcIssueKey,
          token: pl.PrefixListId ?? 'pl-unknown',
          reason: `Dynamic AWS Managed Prefix List (${pl.PrefixListId ?? 'unknown'}) cannot be statically resolved offline; fail-closed for CAB review.`,
          severity: 'HIGH',
        });
      }

      for (const v6 of perm.Ipv6Ranges ?? []) {
        const ruleId = `aws-v6-${seq++}`;
        unknownReferences.push({
          id: `unk-${ruleId}`,
          ruleId,
          rfcIssueKey,
          token: v6.CidrIpv6 ?? '::/0',
          reason: `IPv6 rule (${v6.CidrIpv6 ?? 'unknown'}) is outside IPv4 prefix solver scope; requires manual IPv6 segmentation check.`,
          severity: 'MEDIUM',
        });
      }
    }
  }

  parseNotes.push(
    `Parsed ${groups.length} AWS Security Group(s), ${rules.length} ingress rule(s), and ${unknownReferences.length} unmodeled reference(s).`
  );

  return {
    format: 'aws_sg_json',
    sourceLabel,
    zones: Array.from(zonesMap.values()),
    rules,
    unknownReferences,
    parseNotes,
  };
}

interface TerraformResourceChange {
  address?: string;
  type?: string;
  name?: string;
  change?: {
    actions?: string[];
    after?: Record<string, unknown> | null;
    after_unknown?: Record<string, unknown> | null;
  };
}

export function parseTerraformPlanJson(
  obj: { resource_changes?: TerraformResourceChange[] },
  sourceLabel: string,
  existingZones: SecurityZone[] = [],
  origin: RuleOrigin = 'PROPOSED_RFC',
  rfcIssueKey?: string
): ParsedRulesPayload {
  const zonesMap = new Map<string, SecurityZone>(
    existingZones.map((z) => [z.id, { ...z, cidrs: [...z.cidrs] }])
  );
  const rules: NetworkRule[] = [];
  const unknownReferences: UnknownReference[] = [];
  const parseNotes: string[] = [];

  const changes = obj.resource_changes ?? [];
  let seq = 1;

  for (const rc of changes) {
    const actions = rc.change?.actions ?? [];
    if (actions.every((a) => a === 'no-op' || a === 'read')) continue;
    const after = rc.change?.after;
    const afterUnknown = rc.change?.after_unknown ?? {};
    const resourceType = rc.type ?? '';
    const address = rc.address ?? rc.name ?? `tf_resource_${seq}`;

    if (
      ![
        'aws_security_group',
        'aws_security_group_rule',
        'aws_vpc_security_group_ingress_rule',
        'azurerm_network_security_rule',
        'google_compute_firewall',
      ].includes(resourceType)
    ) {
      continue;
    }

    // Fail-closed check for dynamic (known after apply) network selectors
    for (const unknownKey of ['cidr_blocks', 'cidr_ipv4', 'referenced_security_group_id', 'prefix_list_id', 'source_ranges']) {
      if (afterUnknown && afterUnknown[unknownKey]) {
        const ruleId = `tf-unk-${seq++}`;
        unknownReferences.push({
          id: `unk-${ruleId}`,
          ruleId,
          rfcIssueKey,
          token: `${address}.${unknownKey}`,
          reason: `Terraform plan marks ${address}.${unknownKey} as (known after apply); fail-closed until static CIDR is pinned.`,
          severity: 'HIGH',
        });
      }
    }

    if (!after || actions.includes('delete')) continue;

    if (resourceType === 'aws_security_group') {
      const sgName = String(after.name ?? rc.name ?? address);
      const tags = (after.tags as Record<string, string> | undefined) ?? {};
      const dstZone = ensureZone(zonesMap, tags.Zone || tags.zone || sgName, tags.Cidr || tags.cidr, String(after.description ?? ''));
      const dstCidr = dstZone.cidrs[0] ?? '10.0.0.0/24';
      const ingressList = Array.isArray(after.ingress) ? (after.ingress as Array<Record<string, unknown>>) : [];

      for (const ing of ingressList) {
        const protocol = normalizeProtocol(ing.protocol as string) ?? 'any';
        const portRange = formatPortFromAws(
          typeof ing.from_port === 'number' ? ing.from_port : undefined,
          typeof ing.to_port === 'number' ? ing.to_port : undefined,
          protocol
        );
        const cidrs = Array.isArray(ing.cidr_blocks) ? (ing.cidr_blocks as string[]) : [];
        const prefixLists = Array.isArray(ing.prefix_list_ids) ? (ing.prefix_list_ids as string[]) : [];

        for (const pl of prefixLists) {
          const ruleId = `tf-pl-${seq++}`;
          unknownReferences.push({
            id: `unk-${ruleId}`,
            ruleId,
            rfcIssueKey,
            token: pl,
            reason: `Dynamic prefix list ${pl} inside ${address} cannot be expanded statically.`,
            severity: 'HIGH',
          });
        }

        for (const rawCidr of cidrs) {
          const parsed = parseCidr(rawCidr);
          const ruleId = `tf-sg-${seq++}`;
          if (!parsed) {
            unknownReferences.push({
              id: `unk-${ruleId}`,
              ruleId,
              rfcIssueKey,
              token: rawCidr,
              reason: `Invalid CIDR "${rawCidr}" in ${address}`,
              severity: 'HIGH',
            });
            continue;
          }
          const srcZone = resolveZoneForCidr(zonesMap, parsed.canonical, `CIDR ${parsed.canonical}`);
          rules.push({
            id: ruleId,
            name: String(ing.description || `${address}: ${srcZone.name} -> ${dstZone.name}`),
            priority: 100 + seq,
            action: 'ALLOW',
            sourceZoneId: srcZone.id,
            destZoneId: dstZone.id,
            sourceCidr: parsed.canonical,
            destCidr: dstCidr,
            protocol,
            portRange,
            origin,
            rfcIssueKey,
            comment: String(ing.description ?? address),
            enabled: true,
          });
        }
      }
    } else if (resourceType === 'aws_security_group_rule' || resourceType === 'aws_vpc_security_group_ingress_rule') {
      const ruleType = String(after.type ?? 'ingress').toLowerCase();
      if (ruleType !== 'ingress') continue;
      const protocol = normalizeProtocol(String(after.ip_protocol ?? after.protocol ?? 'tcp')) ?? 'any';
      const portRange = formatPortFromAws(
        typeof after.from_port === 'number' ? after.from_port : undefined,
        typeof after.to_port === 'number' ? after.to_port : undefined,
        protocol
      );
      const targetLabel = String(after.target_zone ?? after.security_group_id ?? rc.name ?? address);
      const dstZone = ensureZone(zonesMap, targetLabel, typeof after.target_cidr === 'string' ? after.target_cidr : undefined);
      const dstCidr = dstZone.cidrs[0] ?? '10.0.0.0/24';
      const cidrs = Array.isArray(after.cidr_blocks)
        ? (after.cidr_blocks as string[])
        : typeof after.cidr_ipv4 === 'string'
          ? [after.cidr_ipv4]
          : [];

      for (const rawCidr of cidrs) {
        const parsed = parseCidr(rawCidr);
        const ruleId = `tf-rule-${seq++}`;
        if (!parsed) {
          unknownReferences.push({
            id: `unk-${ruleId}`,
            ruleId,
            rfcIssueKey,
            token: rawCidr,
            reason: `Invalid CIDR "${rawCidr}" in ${address}`,
            severity: 'HIGH',
          });
          continue;
        }
        const srcZone = resolveZoneForCidr(zonesMap, parsed.canonical, `CIDR ${parsed.canonical}`);
        rules.push({
          id: ruleId,
          name: String(after.description || `${address}: ${srcZone.name} -> ${dstZone.name}`),
          priority: 100 + seq,
          action: 'ALLOW',
          sourceZoneId: srcZone.id,
          destZoneId: dstZone.id,
          sourceCidr: parsed.canonical,
          destCidr: dstCidr,
          protocol,
          portRange,
          origin,
          rfcIssueKey,
          comment: String(after.description ?? address),
          enabled: true,
        });
      }
    } else if (resourceType === 'azurerm_network_security_rule') {
      const access = String(after.access ?? 'Allow').toUpperCase();
      const action: RuleAction = access === 'DENY' ? 'DENY' : 'ALLOW';
      const protocol = normalizeProtocol(String(after.protocol ?? 'any')) ?? 'any';
      const portRange = String(after.destination_port_range ?? 'any');
      const srcRaw = String(after.source_address_prefix ?? 'any');
      const dstRaw = String(after.destination_address_prefix ?? 'any');
      const srcParsed = parseCidr(srcRaw);
      const dstParsed = parseCidr(dstRaw);
      const ruleId = `tf-az-${seq++}`;
      if (!srcParsed || !dstParsed) {
        unknownReferences.push({
          id: `unk-${ruleId}`,
          ruleId,
          rfcIssueKey,
          token: !srcParsed ? srcRaw : dstRaw,
          reason: `Azure Service Tag or non-CIDR selector in ${address} requires manual verification.`,
          severity: 'HIGH',
        });
        continue;
      }
      const srcZone = resolveZoneForCidr(zonesMap, srcParsed.canonical, `CIDR ${srcParsed.canonical}`);
      const dstZone = resolveZoneForCidr(zonesMap, dstParsed.canonical, String(after.network_security_group_name ?? `CIDR ${dstParsed.canonical}`));
      rules.push({
        id: ruleId,
        name: String(after.name ?? address),
        priority: typeof after.priority === 'number' ? after.priority : 100 + seq,
        action,
        sourceZoneId: srcZone.id,
        destZoneId: dstZone.id,
        sourceCidr: srcParsed.canonical,
        destCidr: dstParsed.canonical,
        protocol,
        portRange: parsePortRange(portRange) ? portRange : 'any',
        origin,
        rfcIssueKey,
        comment: String(after.description ?? address),
        enabled: true,
      });
    } else if (resourceType === 'google_compute_firewall') {
      const dstTag = Array.isArray(after.target_tags) && after.target_tags[0] ? String(after.target_tags[0]) : String(after.name ?? address);
      const dstZone = ensureZone(zonesMap, dstTag);
      const dstCidr = dstZone.cidrs[0] ?? '10.0.0.0/24';
      const sourceRanges = Array.isArray(after.source_ranges) ? (after.source_ranges as string[]) : [];
      const allowBlocks = Array.isArray(after.allow) ? (after.allow as Array<Record<string, unknown>>) : [];
      for (const rawCidr of sourceRanges) {
        const parsed = parseCidr(rawCidr);
        if (!parsed) continue;
        const srcZone = resolveZoneForCidr(zonesMap, parsed.canonical, `CIDR ${parsed.canonical}`);
        for (const blk of allowBlocks) {
          const protocol = normalizeProtocol(String(blk.protocol ?? 'tcp')) ?? 'any';
          const ports = Array.isArray(blk.ports) && blk.ports.length > 0 ? (blk.ports as string[]) : ['any'];
          for (const port of ports) {
            const ruleId = `tf-gcp-${seq++}`;
            rules.push({
              id: ruleId,
              name: `${String(after.name ?? address)} (${protocol}/${port})`,
              priority: typeof after.priority === 'number' ? after.priority : 1000,
              action: 'ALLOW',
              sourceZoneId: srcZone.id,
              destZoneId: dstZone.id,
              sourceCidr: parsed.canonical,
              destCidr: dstCidr,
              protocol,
              portRange: parsePortRange(port) ? port : 'any',
              origin,
              rfcIssueKey,
              comment: String(after.description ?? address),
              enabled: true,
            });
          }
        }
      }
    }
  }

  parseNotes.push(
    `Parsed ${changes.length} Terraform resource change(s) -> ${rules.length} network rule(s), ${unknownReferences.length} computed/unknown reference(s).`
  );

  return {
    format: 'terraform_plan_json',
    sourceLabel,
    zones: Array.from(zonesMap.values()),
    rules,
    unknownReferences,
    parseNotes,
  };
}

export function parseFirewallCsv(
  rawCsv: string,
  sourceLabel: string,
  existingZones: SecurityZone[] = [],
  origin: RuleOrigin = 'PROPOSED_RFC',
  rfcIssueKey?: string
): ParsedRulesPayload {
  const zonesMap = new Map<string, SecurityZone>(
    existingZones.map((z) => [z.id, { ...z, cidrs: [...z.cidrs] }])
  );
  const rules: NetworkRule[] = [];
  const unknownReferences: UnknownReference[] = [];
  const parseNotes: string[] = [];

  const filteredLines = rawCsv
    .split(/\r?\n/)
    .filter((line) => !line.trim().startsWith('#'))
    .join('\n');
  const rows = parseCsvRows(filteredLines);

  if (rows.length < 2) {
    return {
      format: 'firewall_csv',
      sourceLabel,
      zones: Array.from(zonesMap.values()),
      rules: [],
      unknownReferences: [],
      parseNotes: ['CSV contained fewer than 2 rows (header + at least one rule required).'],
    };
  }

  const headers = rows[0].map((h) => h.toLowerCase().replace(/[\s-]+/g, '_'));
  const col = (aliases: string[]): number => {
    for (const a of aliases) {
      const idx = headers.indexOf(a);
      if (idx !== -1) return idx;
    }
    return -1;
  };

  const idxId = col(['rule_id', 'id', 'rule', 'name']);
  const idxName = col(['name', 'rule_name', 'description', 'rule_id', 'id']);
  const idxPriority = col(['priority', 'seq', 'order', 'sequence']);
  const idxAction = col(['action', 'effect', 'disposition']);
  const idxSrcZone = col(['source_zone', 'src_zone', 'from_zone', 'from']);
  const idxDstZone = col(['dest_zone', 'dst_zone', 'destination_zone', 'to_zone', 'to']);
  const idxSrcCidr = col(['source_cidr', 'src_cidr', 'source_ip', 'src_ip', 'source']);
  const idxDstCidr = col(['dest_cidr', 'dst_cidr', 'destination_cidr', 'dest_ip', 'dst_ip', 'destination']);
  const idxProto = col(['protocol', 'proto']);
  const idxPort = col(['port', 'ports', 'dest_port', 'dst_port', 'port_range', 'service']);
  const idxComment = col(['comment', 'notes', 'description']);

  for (let r = 1; r < rows.length; r++) {
    const row = rows[r];
    const get = (i: number): string => (i >= 0 && i < row.length ? row[i].trim() : '');

    const ruleId = get(idxId) || `csv-rule-${r}`;
    const ruleName = get(idxName) || `Firewall Rule ${r}`;
    const priorityRaw = get(idxPriority);
    const priority = priorityRaw && /^\d+$/.test(priorityRaw) ? Number(priorityRaw) : 100 + r * 10;
    const actionRaw = get(idxAction).toUpperCase();
    const action: RuleAction = /^(DENY|DROP|BLOCK|REJECT)$/.test(actionRaw) ? 'DENY' : 'ALLOW';

    const srcCidrRaw = get(idxSrcCidr) || 'any';
    const dstCidrRaw = get(idxDstCidr) || 'any';
    const srcParsed = parseCidr(srcCidrRaw);
    const dstParsed = parseCidr(dstCidrRaw);

    if (!srcParsed) {
      unknownReferences.push({
        id: `unk-${ruleId}-src`,
        ruleId,
        rfcIssueKey,
        token: srcCidrRaw,
        reason: `Unresolved dynamic/FQDN source selector "${srcCidrRaw}" in CSV row ${r + 1}.`,
        severity: 'HIGH',
      });
      continue;
    }
    if (!dstParsed) {
      unknownReferences.push({
        id: `unk-${ruleId}-dst`,
        ruleId,
        rfcIssueKey,
        token: dstCidrRaw,
        reason: `Unresolved dynamic/FQDN destination selector "${dstCidrRaw}" in CSV row ${r + 1}.`,
        severity: 'HIGH',
      });
      continue;
    }

    const srcZoneRaw = get(idxSrcZone);
    const dstZoneRaw = get(idxDstZone);
    const srcZone = srcZoneRaw
      ? ensureZone(zonesMap, srcZoneRaw, srcParsed.canonical === '0.0.0.0/0' ? undefined : srcParsed.canonical)
      : resolveZoneForCidr(zonesMap, srcParsed.canonical, `Zone ${srcParsed.canonical}`);
    const dstZone = dstZoneRaw
      ? ensureZone(zonesMap, dstZoneRaw, dstParsed.canonical === '0.0.0.0/0' ? undefined : dstParsed.canonical)
      : resolveZoneForCidr(zonesMap, dstParsed.canonical, `Zone ${dstParsed.canonical}`);

    const protocol = normalizeProtocol(get(idxProto) || 'tcp') ?? 'any';
    const portRaw = get(idxPort) || 'any';
    const portParsed = parsePortRange(portRaw);
    if (!portParsed) {
      unknownReferences.push({
        id: `unk-${ruleId}-port`,
        ruleId,
        rfcIssueKey,
        token: portRaw,
        reason: `Named or dynamic service/port "${portRaw}" in CSV row ${r + 1} could not be parsed to numeric TCP/UDP port interval.`,
        severity: 'MEDIUM',
      });
      continue;
    }

    rules.push({
      id: ruleId,
      name: ruleName,
      priority,
      action,
      sourceZoneId: srcZone.id,
      destZoneId: dstZone.id,
      sourceCidr: srcParsed.canonical,
      destCidr: dstParsed.canonical,
      protocol,
      portRange: portParsed.from === 0 && portParsed.to === 65535 ? 'any' : portRaw,
      origin,
      rfcIssueKey,
      comment: get(idxComment) || undefined,
      enabled: true,
    });
  }

  parseNotes.push(
    `Parsed ${rows.length - 1} firewall CSV row(s) -> ${rules.length} active rule(s), ${unknownReferences.length} unknown reference(s).`
  );

  return {
    format: 'firewall_csv',
    sourceLabel,
    zones: Array.from(zonesMap.values()),
    rules,
    unknownReferences,
    parseNotes,
  };
}

export function detectAndParseNetworkConfig(
  rawText: string,
  sourceLabel: string,
  existingZones: SecurityZone[] = [],
  origin: RuleOrigin = 'PROPOSED_RFC',
  rfcIssueKey?: string
): ParsedRulesPayload {
  const trimmed = rawText.trim();
  if (!trimmed) {
    throw new Error('Empty configuration payload.');
  }

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new Error('Input begins with JSON syntax but failed JSON.parse.');
    }

    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const obj = parsed as Record<string, unknown>;
      if (Array.isArray(obj.SecurityGroups)) {
        return parseAwsSecurityGroupsJson(
          obj as { SecurityGroups: AwsSecurityGroup[] },
          sourceLabel,
          existingZones,
          origin,
          rfcIssueKey
        );
      }
      if (Array.isArray(obj.resource_changes)) {
        return parseTerraformPlanJson(
          obj as { resource_changes: TerraformResourceChange[] },
          sourceLabel,
          existingZones,
          origin,
          rfcIssueKey
        );
      }
      if (Array.isArray(obj.rules) && Array.isArray(obj.zones)) {
        const z = obj.zones as SecurityZone[];
        const r = (obj.rules as NetworkRule[]).map((rule) => ({
          ...rule,
          origin: rule.origin ?? origin,
          rfcIssueKey: rule.rfcIssueKey ?? rfcIssueKey,
          enabled: rule.enabled ?? true,
        }));
        return {
          format: 'zonediff_json' as InputFormat,
          sourceLabel,
          zones: z,
          rules: r,
          unknownReferences: Array.isArray(obj.unknownReferences)
            ? (obj.unknownReferences as UnknownReference[])
            : [],
          parseNotes: [`Loaded native ZoneDiff bundle (${z.length} zones, ${r.length} rules).`],
        };
      }
    }

    throw new Error(
      'Unrecognized JSON schema. Expected AWS SecurityGroups JSON, Terraform plan JSON (resource_changes), or ZoneDiff JSON.'
    );
  }

  return parseFirewallCsv(trimmed, sourceLabel, existingZones, origin, rfcIssueKey);
}
