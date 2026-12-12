import {
  cidrContains,
  cidrIntersects,
  isAnyPort,
  matchingZonesByCidr,
  parseCidr,
  parsePortRange,
  portContains,
  portIntersects,
  protocolContains,
  sha256Hex,
} from './cidr';
import { getPoliciesForFramework } from './policies';
import type {
  CabWaiver,
  EvaluationResult,
  EvaluationVerdict,
  ForbiddenPathPolicy,
  NetworkRule,
  ReachabilityHop,
  RegulatoryFrameworkId,
  RuleAnomaly,
  SecurityZone,
  SegmentationFinding,
  UnknownReference,
} from './types';

interface EffectiveEdge {
  rule: NetworkRule;
  effectiveSourceZoneId: string;
  effectiveDestZoneId: string;
}

function expandRuleZonePairs(rule: NetworkRule, zones: SecurityZone[]): Array<{ src: string; dst: string }> {
  const srcCidr = parseCidr(rule.sourceCidr);
  const dstCidr = parseCidr(rule.destCidr);
  const srcZones = new Set<string>([rule.sourceZoneId]);
  const dstZones = new Set<string>([rule.destZoneId]);

  if (srcCidr && srcCidr.canonical !== '0.0.0.0/0') {
    for (const zid of matchingZonesByCidr(srcCidr, zones)) {
      srcZones.add(zid);
    }
  }
  if (dstCidr && dstCidr.canonical !== '0.0.0.0/0') {
    for (const zid of matchingZonesByCidr(dstCidr, zones)) {
      dstZones.add(zid);
    }
  }

  const pairs: Array<{ src: string; dst: string }> = [];
  for (const s of srcZones) {
    for (const d of dstZones) {
      if (s !== d) pairs.push({ src: s, dst: d });
    }
  }
  return pairs;
}

export function detectRuleAnomalies(
  rules: NetworkRule[],
  zones: SecurityZone[]
): { anomalies: RuleAnomaly[]; shadowedByDenyIds: Set<string> } {
  const activeRules = rules
    .filter((r) => r.enabled !== false)
    .slice()
    .sort((a, b) => a.priority - b.priority || a.id.localeCompare(b.id));

  const zoneById = new Map(zones.map((z) => [z.id, z]));
  const anomalies: RuleAnomaly[] = [];
  const shadowedByDenyIds = new Set<string>();
  const seenKeys = new Set<string>();

  for (let i = 0; i < activeRules.length; i++) {
    const later = activeRules[i];
    const laterSrc = parseCidr(later.sourceCidr);
    const laterDst = parseCidr(later.destCidr);
    const laterPort = parsePortRange(later.portRange);
    if (!laterSrc || !laterDst || !laterPort) continue;

    for (let j = 0; j < i; j++) {
      const earlier = activeRules[j];
      if (earlier.sourceZoneId !== later.sourceZoneId || earlier.destZoneId !== later.destZoneId) {
        continue;
      }
      const earlySrc = parseCidr(earlier.sourceCidr);
      const earlyDst = parseCidr(earlier.destCidr);
      const earlyPort = parsePortRange(earlier.portRange);
      if (!earlySrc || !earlyDst || !earlyPort) continue;

      const subsumed =
        cidrContains(earlySrc, laterSrc) &&
        cidrContains(earlyDst, laterDst) &&
        protocolContains(earlier.protocol, later.protocol) &&
        portContains(earlyPort, laterPort);

      if (!subsumed) continue;

      const key = `${later.id}::${earlier.id}`;
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);

      if (earlier.action === 'DENY' && later.action === 'ALLOW') {
        shadowedByDenyIds.add(later.id);
        anomalies.push({
          id: `anom-deny-${later.id}`,
          ruleId: later.id,
          ruleName: later.name,
          kind: 'SHADOWED_BY_DENY',
          coveredByRuleId: earlier.id,
          coveredByRuleName: earlier.name,
          reason: `Priority ${earlier.priority} DENY rule "${earlier.name}" completely shadows priority ${later.priority} ALLOW rule "${later.name}" (${later.sourceCidr} -> ${later.destCidr} ${later.protocol}/${later.portRange}).`,
          severity: 'MEDIUM',
        });
      } else if (earlier.action === later.action) {
        const isExact =
          earlySrc.canonical === laterSrc.canonical &&
          earlyDst.canonical === laterDst.canonical &&
          earlier.protocol === later.protocol &&
          earlyPort.from === laterPort.from &&
          earlyPort.to === laterPort.to;
        anomalies.push({
          id: `anom-dup-${later.id}`,
          ruleId: later.id,
          ruleName: later.name,
          kind: isExact ? 'REDUNDANT_RULE' : 'SHADOWED_BY_ALLOW',
          coveredByRuleId: earlier.id,
          coveredByRuleName: earlier.name,
          reason: isExact
            ? `Rule "${later.name}" duplicates higher-priority rule "${earlier.name}" (priority ${earlier.priority}).`
            : `Rule "${later.name}" (${later.sourceCidr}:${later.portRange}) is already subsumed by broader priority ${earlier.priority} rule "${earlier.name}" (${earlier.sourceCidr}:${earlier.portRange}).`,
          severity: 'LOW',
        });
      }
      break;
    }

    // Warn on wide CIDRs even when not targeting restricted zones
    const dstZone = zoneById.get(later.destZoneId);
    if (
      later.action === 'ALLOW' &&
      laterSrc.prefix <= 16 &&
      dstZone &&
      dstZone.tier !== 'EXTERNAL' &&
      later.origin !== 'BASELINE'
    ) {
      anomalies.push({
        id: `anom-broad-${later.id}`,
        ruleId: later.id,
        ruleName: later.name,
        kind: 'BROAD_CIDR_WARNING',
        reason: `Proposed rule "${later.name}" opens a /${laterSrc.prefix} source block (${laterSrc.hostCount.toLocaleString('en-US')} IP addresses) into ${dstZone.name}.`,
        severity: 'MEDIUM',
      });
    }
  }

  return { anomalies, shadowedByDenyIds };
}

function buildEffectiveEdges(
  rules: NetworkRule[],
  zones: SecurityZone[],
  shadowedByDenyIds: Set<string>
): EffectiveEdge[] {
  const active = rules
    .filter((r) => r.enabled !== false)
    .slice()
    .sort((a, b) => a.priority - b.priority || a.id.localeCompare(b.id));

  // Collect explicit DENY rules per (src, dst) pair to verify first-match blocking even across CIDR-expanded edges
  const denyRules = active.filter((r) => r.action === 'DENY');
  const edges: EffectiveEdge[] = [];

  for (const rule of active) {
    if (rule.action !== 'ALLOW') continue;
    if (shadowedByDenyIds.has(rule.id)) continue;

    const rSrc = parseCidr(rule.sourceCidr);
    const rDst = parseCidr(rule.destCidr);
    const rPort = parsePortRange(rule.portRange);

    const pairs = expandRuleZonePairs(rule, zones);
    for (const pair of pairs) {
      let blockedByEarlierDeny = false;
      if (rSrc && rDst && rPort) {
        for (const deny of denyRules) {
          if (deny.priority >= rule.priority) continue;
          const denyPairs = expandRuleZonePairs(deny, zones);
          if (!denyPairs.some((dp) => dp.src === pair.src && dp.dst === pair.dst)) continue;
          const dSrc = parseCidr(deny.sourceCidr);
          const dDst = parseCidr(deny.destCidr);
          const dPort = parsePortRange(deny.portRange);
          if (
            dSrc &&
            dDst &&
            dPort &&
            cidrContains(dSrc, rSrc) &&
            cidrContains(dDst, rDst) &&
            protocolContains(deny.protocol, rule.protocol) &&
            portContains(dPort, rPort)
          ) {
            blockedByEarlierDeny = true;
            break;
          }
        }
      }
      if (!blockedByEarlierDeny) {
        edges.push({
          rule,
          effectiveSourceZoneId: pair.src,
          effectiveDestZoneId: pair.dst,
        });
      }
    }
  }

  return edges;
}

function findShortestReachablePaths(
  zones: SecurityZone[],
  edges: EffectiveEdge[],
  maxDepth = 5
): Array<{
  fromZoneId: string;
  toZoneId: string;
  hops: ReachabilityHop[];
  isNewInProposal: boolean;
  usesConcurrentRfc: boolean;
}> {
  const adjacency = new Map<string, EffectiveEdge[]>();
  for (const edge of edges) {
    const list = adjacency.get(edge.effectiveSourceZoneId) ?? [];
    list.push(edge);
    adjacency.set(edge.effectiveSourceZoneId, list);
  }

  const results: Array<{
    fromZoneId: string;
    toZoneId: string;
    hops: ReachabilityHop[];
    isNewInProposal: boolean;
    usesConcurrentRfc: boolean;
  }> = [];

  for (const startZone of zones) {
    // BFS finding shortest path(s) to each reachable destination zone, preferring paths that expose new/compositional risks
    const bestByDest = new Map<string, ReachabilityHop[]>();
    const queue: Array<{ zoneId: string; hops: ReachabilityHop[]; visited: Set<string> }> = [
      { zoneId: startZone.id, hops: [], visited: new Set([startZone.id]) },
    ];

    while (queue.length > 0) {
      const current = queue.shift()!;
      if (current.hops.length >= maxDepth) continue;

      const outgoing = adjacency.get(current.zoneId) ?? [];
      for (const edge of outgoing) {
        if (current.visited.has(edge.effectiveDestZoneId)) continue;

        // If chaining hop k -> k+1, check CIDR continuity where concrete subnets are available
        if (current.hops.length > 0) {
          const prevHop = current.hops[current.hops.length - 1];
          const prevDstCidr = parseCidr(prevHop.destCidr);
          const nextSrcCidr = parseCidr(edge.rule.sourceCidr);
          if (
            prevDstCidr &&
            nextSrcCidr &&
            prevDstCidr.canonical !== '0.0.0.0/0' &&
            nextSrcCidr.canonical !== '0.0.0.0/0' &&
            !cidrIntersects(prevDstCidr, nextSrcCidr)
          ) {
            // Destination host/subnet reached in hop k does not intersect hop k+1 source CIDR
            continue;
          }
        }

        const hop: ReachabilityHop = {
          ruleId: edge.rule.id,
          ruleName: edge.rule.name,
          fromZoneId: edge.effectiveSourceZoneId,
          toZoneId: edge.effectiveDestZoneId,
          sourceCidr: edge.rule.sourceCidr,
          destCidr: edge.rule.destCidr,
          protocol: edge.rule.protocol,
          portRange: edge.rule.portRange,
          origin: edge.rule.origin,
          rfcIssueKey: edge.rule.rfcIssueKey,
          ownerTeam: edge.rule.ownerTeam,
        };

        const nextHops = [...current.hops, hop];
        const destId = edge.effectiveDestZoneId;

        if (!bestByDest.has(destId)) {
          bestByDest.set(destId, nextHops);
        }

        const nextVisited = new Set(current.visited);
        nextVisited.add(destId);
        queue.push({ zoneId: destId, hops: nextHops, visited: nextVisited });
      }
    }

    for (const [toZoneId, hops] of bestByDest.entries()) {
      results.push({
        fromZoneId: startZone.id,
        toZoneId,
        hops,
        isNewInProposal: hops.some((h) => h.origin === 'PROPOSED_RFC'),
        usesConcurrentRfc: hops.some((h) => h.origin === 'CONCURRENT_RFC'),
      });
    }
  }

  return results;
}

function doesPathViolatePolicy(
  fromZone: SecurityZone,
  toZone: SecurityZone,
  hops: ReachabilityHop[],
  policy: ForbiddenPathPolicy
): boolean {
  if (!policy.fromTiers.includes(fromZone.tier)) return false;
  if (!policy.toTiers.includes(toZone.tier)) return false;

  if (!policy.forbiddenPorts || policy.forbiddenPorts.length === 0) {
    return true;
  }

  const finalHop = hops[hops.length - 1];
  const hopPort = parsePortRange(finalHop.portRange);
  if (!hopPort) return true;
  return policy.forbiddenPorts.some((fp) => {
    const parsedFp = parsePortRange(fp);
    return parsedFp ? portIntersects(hopPort, parsedFp) : false;
  });
}

function suggestNarrowCidrForZone(zone: SecurityZone | undefined, fallbackCidr: string): string {
  const zonePrimary = zone?.cidrs.map((c) => parseCidr(c)).find((c) => c && c.prefix > 0);
  if (zonePrimary) {
    if (zonePrimary.prefix >= 28) return zonePrimary.canonical;
    const hostIp = (zonePrimary.start + 14) >>> 0;
    return `${(hostIp >>> 24) & 255}.${(hostIp >>> 16) & 255}.${(hostIp >>> 8) & 255}.${hostIp & 255}/32`;
  }
  const parsed = parseCidr(fallbackCidr);
  if (!parsed || parsed.prefix === 0) return '10.10.20.14/32';
  const hostIp = (parsed.start + 14) >>> 0;
  return `${(hostIp >>> 24) & 255}.${(hostIp >>> 16) & 255}.${(hostIp >>> 8) & 255}.${hostIp & 255}/32`;
}

export interface EvaluateSegmentationInput {
  framework: RegulatoryFrameworkId;
  zones: SecurityZone[];
  baselineRules: NetworkRule[];
  proposedRules: NetworkRule[];
  concurrentRules?: NetworkRule[];
  unknownReferences?: UnknownReference[];
  waivers?: CabWaiver[];
  evaluatedAt?: string;
}

export function evaluateSegmentation(input: EvaluateSegmentationInput): EvaluationResult {
  const {
    framework,
    zones,
    baselineRules,
    proposedRules,
    concurrentRules = [],
    unknownReferences = [],
    waivers = [],
    evaluatedAt = new Date().toISOString(),
  } = input;

  const zoneById = new Map(zones.map((z) => [z.id, z]));
  const allRules: NetworkRule[] = [...baselineRules, ...proposedRules, ...concurrentRules];
  const policies = getPoliciesForFramework(framework);

  const { anomalies, shadowedByDenyIds } = detectRuleAnomalies(allRules, zones);
  const edges = buildEffectiveEdges(allRules, zones, shadowedByDenyIds);
  const reachablePairs = findShortestReachablePaths(zones, edges, 5);

  // Pre-compute baseline+proposed ONLY reachability so we can mathematically prove cross-RFC composition!
  const singleRfcRules = [...baselineRules, ...proposedRules];
  const singleAnom = detectRuleAnomalies(singleRfcRules, zones);
  const singleEdges = buildEffectiveEdges(singleRfcRules, zones, singleAnom.shadowedByDenyIds);
  const singleReachable = new Set(
    findShortestReachablePaths(zones, singleEdges, 5).map((p) => `${p.fromZoneId}->${p.toZoneId}`)
  );

  // Pre-compute baseline+concurrent ONLY reachability too
  const concurrentOnlyRules = [...baselineRules, ...concurrentRules];
  const concAnom = detectRuleAnomalies(concurrentOnlyRules, zones);
  const concEdges = buildEffectiveEdges(concurrentOnlyRules, zones, concAnom.shadowedByDenyIds);
  const concReachable = new Set(
    findShortestReachablePaths(zones, concEdges, 5).map((p) => `${p.fromZoneId}->${p.toZoneId}`)
  );

  const findings: SegmentationFinding[] = [];
  const emittedFindingKeys = new Set<string>();

  const hasProposedRules = proposedRules.some((r) => r.enabled !== false);

  for (const pair of reachablePairs) {
    // Only attribute a breach to this RFC when this RFC actually contributes at least one hop
    // (or when auditing a pure baseline topology with zero proposed rules).
    if (hasProposedRules && !pair.isNewInProposal) continue;

    const fromZone = zoneById.get(pair.fromZoneId);
    const toZone = zoneById.get(pair.toZoneId);
    if (!fromZone || !toZone) continue;

    for (const policy of policies) {
      if (!doesPathViolatePolicy(fromZone, toZone, pair.hops, policy)) continue;

      const dedupKey = `${policy.id}::${pair.fromZoneId}->${pair.toZoneId}`;
      if (emittedFindingKeys.has(dedupKey)) continue;
      emittedFindingKeys.add(dedupKey);

      const involvedRfcKeys = Array.from(
        new Set(pair.hops.map((h) => h.rfcIssueKey).filter((k): k is string => Boolean(k)))
      );
      const pairKey = `${pair.fromZoneId}->${pair.toZoneId}`;
      const isCompositional =
        pair.isNewInProposal &&
        pair.usesConcurrentRfc &&
        !singleReachable.has(pairKey) &&
        !concReachable.has(pairKey);
      const isMultiHop = pair.hops.length > 1;

      const kind = isCompositional
        ? 'CROSS_RFC_COMPOSITIONAL_BREACH'
        : isMultiHop
          ? 'TRANSITIVE_MULTI_HOP_BREACH'
          : 'DIRECT_SEGMENTATION_BREACH';

      const pathZoneIds = [pair.fromZoneId, ...pair.hops.map((h) => h.toZoneId)];
      const pathNames = pathZoneIds.map((zid) => zoneById.get(zid)?.name ?? zid).join(' -> ');

      // Find the proposed rule along this path to generate a concrete inline fix suggestion
      const proposedHop = pair.hops.find((h) => h.origin === 'PROPOSED_RFC') ?? pair.hops[pair.hops.length - 1];
      const proposedRuleObj = proposedRules.find((r) => r.id === proposedHop.ruleId);

      let suggestedPatch: SegmentationFinding['suggestedPatch'];
      if (proposedRuleObj) {
        const srcParsed = parseCidr(proposedRuleObj.sourceCidr);
        const nominalZone = zoneById.get(proposedRuleObj.sourceZoneId);
        if (srcParsed && srcParsed.prefix < 28 && nominalZone && nominalZone.id !== proposedHop.fromZoneId) {
          const narrowed = suggestNarrowCidrForZone(nominalZone, proposedRuleObj.sourceCidr);
          suggestedPatch = {
            ruleId: proposedRuleObj.id,
            field: 'sourceCidr',
            currentValue: proposedRuleObj.sourceCidr,
            recommendedValue: narrowed,
            label: `Narrow source CIDR to ${narrowed} (${nominalZone.name} only)`,
          };
        } else {
          suggestedPatch = {
            ruleId: proposedRuleObj.id,
            field: 'action',
            currentValue: proposedRuleObj.action,
            recommendedValue: 'DENY',
            label: `Change "${proposedRuleObj.name}" to DENY`,
          };
        }
      }

      const summary = isCompositional
        ? `Compositional cross-RFC breach: ${involvedRfcKeys.join(' + ')} each appear safe alone, yet together open ${pathNames} (${pair.hops.length} hops) violating ${policy.controlCode}.`
        : isMultiHop
          ? `Multi-hop transitive breach (${pair.hops.length} hops): ${pathNames} violates ${policy.controlCode}.`
          : `Direct segmentation breach: ${pathNames} violates ${policy.controlCode}.`;

      findings.push({
        id: `find-${policy.id}-${pair.fromZoneId}-${pair.toZoneId}`,
        kind,
        severity: policy.severity,
        controlCode: policy.controlCode,
        policyId: policy.id,
        title: isCompositional
          ? `Cross-RFC Compositional Breach (${involvedRfcKeys.join(' + ')})`
          : isMultiHop
            ? `Transitive ${pair.hops.length}-Hop Breach into ${toZone.name}`
            : `Direct Boundary Breach into ${toZone.name}`,
        summary,
        pathZoneIds,
        hops: pair.hops,
        involvedRfcKeys,
        isCompositional,
        isMultiHop,
        remediationHint: suggestedPatch
          ? suggestedPatch.label
          : `Restrict or deny hop "${proposedHop.ruleName}" so ${fromZone.name} cannot reach ${toZone.name}.`,
        suggestedPatch,
      });
    }
  }

  // Policy checks on individual proposed rules targeting RESTRICTED_DATA or OT_INDUSTRIAL
  const strictPolicy = policies.find((p) => p.maxAllowedPrefixToRestricted !== undefined);
  for (const rule of proposedRules) {
    if (rule.enabled === false || rule.action !== 'ALLOW' || shadowedByDenyIds.has(rule.id)) continue;
    const dstZone = zoneById.get(rule.destZoneId);
    if (!dstZone || (dstZone.tier !== 'RESTRICTED_DATA' && dstZone.tier !== 'OT_INDUSTRIAL')) continue;

    const srcParsed = parseCidr(rule.sourceCidr);
    const portParsed = parsePortRange(rule.portRange);
    const maxPrefix = strictPolicy?.maxAllowedPrefixToRestricted ?? 28;

    if (srcParsed && srcParsed.prefix < maxPrefix) {
      const nominalSrc = zoneById.get(rule.sourceZoneId);
      const recommended = suggestNarrowCidrForZone(nominalSrc, rule.sourceCidr);
      findings.push({
        id: `find-broad-${rule.id}`,
        kind: 'OVERLY_BROAD_CIDR',
        severity: 'HIGH',
        controlCode: strictPolicy?.controlCode ?? 'SEG-CIDR-01',
        policyId: strictPolicy?.id ?? 'cidr-width',
        title: `Overly Broad /${srcParsed.prefix} CIDR into ${dstZone.name}`,
        summary: `Rule "${rule.name}" permits ${rule.sourceCidr} (${srcParsed.hostCount.toLocaleString('en-US')} hosts) into restricted zone ${dstZone.name}; policy requires /${maxPrefix} or narrower.`,
        pathZoneIds: [rule.sourceZoneId, rule.destZoneId],
        hops: [
          {
            ruleId: rule.id,
            ruleName: rule.name,
            fromZoneId: rule.sourceZoneId,
            toZoneId: rule.destZoneId,
            sourceCidr: rule.sourceCidr,
            destCidr: rule.destCidr,
            protocol: rule.protocol,
            portRange: rule.portRange,
            origin: rule.origin,
            rfcIssueKey: rule.rfcIssueKey,
            ownerTeam: rule.ownerTeam,
          },
        ],
        involvedRfcKeys: rule.rfcIssueKey ? [rule.rfcIssueKey] : [],
        isCompositional: false,
        isMultiHop: false,
        remediationHint: `Narrow source CIDR from ${rule.sourceCidr} to ${recommended}.`,
        suggestedPatch: {
          ruleId: rule.id,
          field: 'sourceCidr',
          currentValue: rule.sourceCidr,
          recommendedValue: recommended,
          label: `Narrow CIDR to ${recommended}`,
        },
      });
    }

    if (portParsed && isAnyPort(portParsed) && strictPolicy?.disallowAnyPortToRestricted) {
      findings.push({
        id: `find-anyport-${rule.id}`,
        kind: 'UNRESTRICTED_PORT_TO_CRITICAL_ZONE',
        severity: 'CRITICAL',
        controlCode: strictPolicy.controlCode,
        policyId: strictPolicy.id,
        title: `Unrestricted Port (ANY) into ${dstZone.name}`,
        summary: `Rule "${rule.name}" permits all ports (0-65535) into ${dstZone.name}. Explicit application ports are mandatory.`,
        pathZoneIds: [rule.sourceZoneId, rule.destZoneId],
        hops: [
          {
            ruleId: rule.id,
            ruleName: rule.name,
            fromZoneId: rule.sourceZoneId,
            toZoneId: rule.destZoneId,
            sourceCidr: rule.sourceCidr,
            destCidr: rule.destCidr,
            protocol: rule.protocol,
            portRange: rule.portRange,
            origin: rule.origin,
            rfcIssueKey: rule.rfcIssueKey,
            ownerTeam: rule.ownerTeam,
          },
        ],
        involvedRfcKeys: rule.rfcIssueKey ? [rule.rfcIssueKey] : [],
        isCompositional: false,
        isMultiHop: false,
        remediationHint: `Restrict port range on "${rule.name}" to explicit required port (e.g., 443 or 5432).`,
        suggestedPatch: {
          ruleId: rule.id,
          field: 'portRange',
          currentValue: rule.portRange,
          recommendedValue: '443',
          label: 'Restrict port to 443',
        },
      });
    }
  }

  // Deterministic canonical proof digest (independent of evaluatedAt timestamp!)
  const canonicalPayload = JSON.stringify({
    framework,
    zones: zones
      .map((z) => ({ id: z.id, tier: z.tier, cidrs: [...z.cidrs].sort() }))
      .sort((a, b) => a.id.localeCompare(b.id)),
    rules: allRules
      .filter((r) => r.enabled !== false)
      .map((r) => ({
        id: r.id,
        priority: r.priority,
        action: r.action,
        s: r.sourceZoneId,
        d: r.destZoneId,
        sc: r.sourceCidr,
        dc: r.destCidr,
        p: r.protocol,
        pt: r.portRange,
        o: r.origin,
        k: r.rfcIssueKey ?? '',
      }))
      .sort((a, b) => a.priority - b.priority || a.id.localeCompare(b.id)),
    unknowns: unknownReferences.map((u) => u.token).sort(),
    findingIds: findings.map((f) => f.id).sort(),
  });
  const proofDigestSha256 = sha256Hex(canonicalPayload);

  // Determine verdict honoring valid unexpired waivers bound to this exact proof digest
  const nowMs = Date.parse(evaluatedAt);
  const validWaivedFindingIds = new Set(
    waivers
      .filter(
        (w) =>
          w.proofDigestAtWaiver === proofDigestSha256 &&
          (!w.expiresAt || Date.parse(w.expiresAt) > nowMs)
      )
      .map((w) => w.findingId)
  );

  const unwaivedFindings = findings.filter((f) => !validWaivedFindingIds.has(f.id));
  let verdict: EvaluationVerdict;
  if (unwaivedFindings.length > 0) {
    verdict = 'BLOCKED';
  } else if (unknownReferences.length > 0) {
    verdict = 'MANUAL_REVIEW';
  } else if (findings.length > 0 && validWaivedFindingIds.size > 0) {
    verdict = 'WAIVED';
  } else {
    verdict = 'VERIFIED_SAFE';
  }

  return {
    framework,
    verdict,
    totalRulesEvaluated: allRules.filter((r) => r.enabled !== false).length,
    baselineRuleCount: baselineRules.filter((r) => r.enabled !== false).length,
    proposedRuleCount: proposedRules.filter((r) => r.enabled !== false).length,
    concurrentRuleCount: concurrentRules.filter((r) => r.enabled !== false).length,
    findings,
    anomalies,
    unknownReferences,
    reachablePairs,
    proofDigestSha256,
    evaluatedAt,
  };
}
