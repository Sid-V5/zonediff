import React, { useEffect, useMemo, useState } from 'react';
import type {
  EvaluationResult,
  NetworkRule,
  SecurityZone,
  SegmentationFinding,
  ZoneTier,
} from '../../../packages/core/src/types';

interface TopologyCanvasProps {
  zones: SecurityZone[];
  rules: NetworkRule[];
  evaluation: EvaluationResult;
  selectedFindingId: string | null;
  onSelectFinding?: (findingId: string | null) => void;
}

const TIER_COLUMNS: Record<ZoneTier, number> = {
  EXTERNAL: 0,
  DMZ: 0,
  CORPORATE: 1,
  APPLICATION: 2,
  RESTRICTED_DATA: 3,
  OT_INDUSTRIAL: 3,
};

const COLUMN_HEADERS: Record<number, string> = {
  0: 'UNTRUSTED / DMZ',
  1: 'CORPORATE',
  2: 'APPLICATION TIER',
  3: 'RESTRICTED / OT',
};

const TIER_LABELS: Record<ZoneTier, string> = {
  EXTERNAL: 'External',
  DMZ: 'DMZ / Jump',
  CORPORATE: 'Corporate',
  APPLICATION: 'Application',
  RESTRICTED_DATA: 'Restricted Data',
  OT_INDUSTRIAL: 'OT Industrial',
};

const TIER_COLORS_LIGHT: Record<ZoneTier, { bg: string; border: string; badge: string; badgeText: string }> = {
  EXTERNAL: { bg: '#fff4e5', border: '#e69500', badge: '#ffe2bd', badgeText: '#7a4100' },
  DMZ: { bg: '#fffaf0', border: '#d99b26', badge: '#fff0c2', badgeText: '#7a4f01' },
  CORPORATE: { bg: '#f4f5f7', border: '#8993a4', badge: '#ebecf0', badgeText: '#42526e' },
  APPLICATION: { bg: '#f0f7ff', border: '#4c9aff', badge: '#deebff', badgeText: '#0747a6' },
  RESTRICTED_DATA: { bg: '#fff5f5', border: '#e5695f', badge: '#ffebe6', badgeText: '#ae2e24' },
  OT_INDUSTRIAL: { bg: '#fff5f5', border: '#c9372c', badge: '#ffebe6', badgeText: '#ae2e24' },
};

const TIER_COLORS_DARK: Record<ZoneTier, { bg: string; border: string; badge: string; badgeText: string }> = {
  EXTERNAL: { bg: '#33281b', border: '#e2b203', badge: '#4c3818', badgeText: '#f8e6a0' },
  DMZ: { bg: '#2e291d', border: '#cf9f02', badge: '#473c17', badgeText: '#f5cd47' },
  CORPORATE: { bg: '#282e33', border: '#596773', badge: '#38414a', badgeText: '#b6c2cf' },
  APPLICATION: { bg: '#1c2b41', border: '#579dff', badge: '#09326c', badgeText: '#cce0ff' },
  RESTRICTED_DATA: { bg: '#361f1d', border: '#f87168', badge: '#42221f', badgeText: '#ffd5d2' },
  OT_INDUSTRIAL: { bg: '#361f1d', border: '#f87168', badge: '#42221f', badgeText: '#ffd5d2' },
};

const NODE_W = 166;
const NODE_H = 72;
const COL_GAP = 64;
const ROW_GAP = 64;
const PAD_X = 20;
const PAD_Y = 44;

interface PositionedNode {
  zone: SecurityZone;
  colIdx: number;
  x: number;
  y: number;
  cx: number;
  cy: number;
}

interface VisualEdge {
  id: string;
  from: PositionedNode;
  to: PositionedNode;
  rule: NetworkRule;
  isBreach: boolean;
  isSelectedBreach: boolean;
  findingId?: string;
  isShadowed: boolean;
  isConcurrent: boolean;
  label: string;
}

export const TopologyCanvas: React.FC<TopologyCanvasProps> = ({
  zones,
  rules,
  evaluation,
  selectedFindingId,
  onSelectFinding,
}) => {
  const [zoom, setZoom] = useState(1);
  const [hoveredEdge, setHoveredEdge] = useState<VisualEdge | null>(null);
  const [selectedZoneId, setSelectedZoneId] = useState<string | null>(null);
  const [isDark, setIsDark] = useState(
    () => typeof document !== 'undefined' && document.documentElement.getAttribute('data-color-mode') === 'dark'
  );

  useEffect(() => {
    if (typeof document === 'undefined' || typeof MutationObserver === 'undefined') return;
    const sync = () => setIsDark(document.documentElement.getAttribute('data-color-mode') === 'dark');
    sync();
    const obs = new MutationObserver(sync);
    obs.observe(document.documentElement, { attributes: true, attributeFilter: ['data-color-mode'] });
    return () => obs.disconnect();
  }, []);

  const tierColors = isDark ? TIER_COLORS_DARK : TIER_COLORS_LIGHT;
  const colHeaderColor = isDark ? '#8c9bab' : '#626f86';
  const breachStroke = isDark ? '#f87168' : '#c9372c';
  const proposedStroke = isDark ? '#579dff' : '#0c66e4';
  const concurrentStroke = isDark ? '#9f8fef' : '#6e5dc6';
  const baseStroke = isDark ? '#738496' : '#8993a4';
  const denyStroke = isDark ? '#596773' : '#c1c7d0';

  const selectedFinding: SegmentationFinding | undefined = useMemo(() => {
    if (selectedFindingId) {
      return evaluation.findings.find((f) => f.id === selectedFindingId);
    }
    return evaluation.findings[0];
  }, [evaluation.findings, selectedFindingId]);

  const { nodes, edges, width, height, breachZoneIds, columnMeta } = useMemo(() => {
    const colBuckets: Map<number, SecurityZone[]> = new Map();
    for (const z of zones) {
      const col = TIER_COLUMNS[z.tier] ?? 2;
      const list = colBuckets.get(col) ?? [];
      list.push(z);
      colBuckets.set(col, list);
    }

    const usedCols = Array.from(colBuckets.keys()).sort((a, b) => a - b);
    const maxRows = Math.max(1, ...usedCols.map((c) => (colBuckets.get(c) ?? []).length));
    const totalH = Math.max(310, PAD_Y * 2 + maxRows * NODE_H + (maxRows - 1) * ROW_GAP);
    const totalW = Math.max(
      620,
      PAD_X * 2 + usedCols.length * NODE_W + Math.max(0, usedCols.length - 1) * COL_GAP
    );

    const nodeList: PositionedNode[] = [];
    const nodeById = new Map<string, PositionedNode>();
    const colMeta: Array<{ x: number; label: string }> = [];

    usedCols.forEach((origCol, colIdx) => {
      const list = colBuckets.get(origCol) ?? [];
      const colHeight = list.length * NODE_H + (list.length - 1) * ROW_GAP;
      const startY = Math.max(PAD_Y, (totalH - colHeight) / 2);
      const x = PAD_X + colIdx * (NODE_W + COL_GAP);
      colMeta.push({ x, label: COLUMN_HEADERS[origCol] ?? 'NETWORK TIER' });

      list.forEach((zone, rowIdx) => {
        const y = startY + rowIdx * (NODE_H + ROW_GAP);
        const pos: PositionedNode = {
          zone,
          colIdx,
          x,
          y,
          cx: x + NODE_W / 2,
          cy: y + NODE_H / 2,
        };
        nodeList.push(pos);
        nodeById.set(zone.id, pos);
      });
    });

    const shadowedRuleIds = new Set(
      evaluation.anomalies.filter((a) => a.kind === 'SHADOWED_BY_DENY').map((a) => a.ruleId)
    );

    const allBreachPairs = new Set<string>();
    const selectedBreachPairs = new Set<string>();
    const breachZones = new Set<string>();

    for (const f of evaluation.findings) {
      for (const h of f.hops) {
        const key = `${h.fromZoneId}->${h.toZoneId}::${h.ruleId}`;
        allBreachPairs.add(key);
        breachZones.add(h.fromZoneId);
        breachZones.add(h.toZoneId);
        if (selectedFinding && f.id === selectedFinding.id) {
          selectedBreachPairs.add(key);
        }
      }
    }

    const visualEdges: VisualEdge[] = [];
    const seenEdgeKeys = new Set<string>();

    // Emit breach hops first (including CIDR-overlap expanded hops)
    for (const f of evaluation.findings) {
      for (const h of f.hops) {
        const key = `${h.fromZoneId}->${h.toZoneId}::${h.ruleId}`;
        if (seenEdgeKeys.has(key)) continue;
        const from = nodeById.get(h.fromZoneId);
        const to = nodeById.get(h.toZoneId);
        if (!from || !to) continue;
        seenEdgeKeys.add(key);
        const matchingRule = rules.find((r) => r.id === h.ruleId);
        const ruleObj: NetworkRule = matchingRule ?? {
          id: h.ruleId,
          name: h.ruleName,
          priority: 50,
          action: 'ALLOW',
          sourceZoneId: h.fromZoneId,
          destZoneId: h.toZoneId,
          sourceCidr: h.sourceCidr,
          destCidr: h.destCidr,
          protocol: h.protocol,
          portRange: h.portRange,
          origin: h.origin,
          rfcIssueKey: h.rfcIssueKey,
          ownerTeam: h.ownerTeam,
        };
        visualEdges.push({
          id: key,
          from,
          to,
          rule: ruleObj,
          isBreach: true,
          isSelectedBreach: selectedBreachPairs.has(key),
          findingId: f.id,
          isShadowed: false,
          isConcurrent: h.origin === 'CONCURRENT_RFC',
          label: `${h.rfcIssueKey ? `${h.rfcIssueKey} ` : ''}:${h.portRange}`,
        });
      }
    }

    // Emit remaining rules (skip self-loops and shadowed/deny duplicates cluttering multi-column spans unless hovered)
    for (const r of rules) {
      if (r.enabled === false) continue;
      if (r.sourceZoneId === r.destZoneId) continue;
      const key = `${r.sourceZoneId}->${r.destZoneId}::${r.id}`;
      if (seenEdgeKeys.has(key)) continue;
      const from = nodeById.get(r.sourceZoneId);
      const to = nodeById.get(r.destZoneId);
      if (!from || !to) continue;
      seenEdgeKeys.add(key);
      visualEdges.push({
        id: key,
        from,
        to,
        rule: r,
        isBreach: allBreachPairs.has(key),
        isSelectedBreach: selectedBreachPairs.has(key),
        isShadowed: shadowedRuleIds.has(r.id),
        isConcurrent: r.origin === 'CONCURRENT_RFC',
        label:
          r.action === 'DENY'
            ? `DENY`
            : shadowedRuleIds.has(r.id)
              ? `SHADOWED`
              : `${r.rfcIssueKey ? `${r.rfcIssueKey} ` : ''}:${r.portRange}`,
      });
    }

    return {
      nodes: nodeList,
      edges: visualEdges,
      width: totalW,
      height: totalH,
      breachZoneIds: breachZones,
      columnMeta: colMeta,
    };
  }, [zones, rules, evaluation, selectedFinding]);

  // Separate parallel edges cleanly
  const edgePairOffsets = useMemo(() => {
    const counts = new Map<string, number>();
    const indices = new Map<string, number>();
    for (const e of edges) {
      const k = `${e.from.zone.id}::${e.to.zone.id}`;
      counts.set(k, (counts.get(k) ?? 0) + 1);
    }
    const offsets = new Map<string, number>();
    for (const e of edges) {
      const k = `${e.from.zone.id}::${e.to.zone.id}`;
      const idx = indices.get(k) ?? 0;
      indices.set(k, idx + 1);
      const total = counts.get(k) ?? 1;
      offsets.set(e.id, (idx - (total - 1) / 2) * 24);
    }
    return offsets;
  }, [edges]);

  const computePath = (e: VisualEdge): { d: string; labelX: number; labelY: number } => {
    const extraOffset = edgePairOffsets.get(e.id) ?? 0;
    const colSpan = Math.abs(e.to.colIdx - e.from.colIdx);

    // Same-column connection: clean direct vertical arrow between bottom/top edges!
    if (colSpan === 0) {
      const down = e.to.y > e.from.y;
      const startX = e.from.cx + extraOffset * 0.6;
      const startY = down ? e.from.y + NODE_H : e.from.y;
      const endX = e.to.cx + extraOffset * 0.6;
      const endY = down ? e.to.y : e.to.y + NODE_H;
      const d = `M ${startX} ${startY} L ${endX} ${endY}`;
      return { d, labelX: startX, labelY: (startY + endY) / 2 };
    }

    const forward = e.to.colIdx > e.from.colIdx;
    const startX = forward ? e.from.x + NODE_W : e.from.x;
    const endX = forward ? e.to.x : e.to.x + NODE_W;

    // Long multi-column skip edges arch neatly over or under intermediate columns so they never slice through cards
    if (colSpan >= 2) {
      const startY = e.from.cy + (e.from.y > height / 2 ? 12 : -12);
      const endY = e.to.cy + (e.to.y > height / 2 ? 12 : -12);
      const archDir = e.from.y >= height / 2 - 20 ? 1 : -1;
      const archY = archDir > 0 ? height - 18 + extraOffset * 0.4 : 26 + extraOffset * 0.4;
      const d = `M ${startX} ${startY} C ${startX + (endX - startX) * 0.25} ${archY}, ${startX + (endX - startX) * 0.75} ${archY}, ${endX} ${endY}`;
      return {
        d,
        labelX: (startX + endX) / 2,
        labelY: archY + (archDir > 0 ? -10 : 8),
      };
    }

    const startY = e.from.cy + extraOffset * 0.4;
    const endY = e.to.cy + extraOffset * 0.4;
    const dx = Math.abs(endX - startX) * 0.46;
    const c1x = forward ? startX + dx : startX - dx;
    const c2x = forward ? endX - dx : endX + dx;
    const d = `M ${startX} ${startY} C ${c1x} ${startY + extraOffset}, ${c2x} ${endY + extraOffset}, ${endX} ${endY}`;
    return {
      d,
      labelX: (startX + endX) / 2,
      labelY: (startY + endY) / 2 + extraOffset * 0.75 - 10,
    };
  };

  return (
    <div className="panel" data-testid="topology-canvas-panel">
      <div className="panel-header">
        <div>
          <h3 className="panel-title">Zone Reachability Topology</h3>
          <span className="panel-subtitle">
            {zones.length} security zones, {rules.filter((r) => r.enabled !== false).length} active rules
            {evaluation.findings.length > 0
              ? ` | ${evaluation.findings.length} violation path(s) highlighted`
              : ' | All segmentation boundaries verified'}
          </span>
        </div>
        <div className="decision-actions">
          <button
            type="button"
            className="btn btn-sm"
            aria-label="Zoom out topology"
            onClick={() => setZoom((z) => Math.max(0.8, Number((z - 0.1).toFixed(2))))}
          >
            -
          </button>
          <span className="mono" style={{ fontSize: 11.5, minWidth: 38, textAlign: 'center' }}>
            {Math.round(zoom * 100)}%
          </span>
          <button
            type="button"
            className="btn btn-sm"
            aria-label="Zoom in topology"
            onClick={() => setZoom((z) => Math.min(1.5, Number((z + 0.1).toFixed(2))))}
          >
            +
          </button>
          <button type="button" className="btn btn-sm" onClick={() => setZoom(1)}>
            Fit
          </button>
        </div>
      </div>

      <div className="canvas-wrap">
        <svg
          width={zoom === 1 ? '100%' : Math.round(width * zoom)}
          height={zoom === 1 ? undefined : Math.round(height * zoom)}
          viewBox={`0 0 ${width} ${height}`}
          role="img"
          aria-label="Network Zone Segmentation and Multi-Hop Reachability Graph"
          style={{ display: 'block', margin: '0 auto', maxWidth: zoom === 1 ? '100%' : 'none' }}
        >
          <defs>
            <marker id="arrow-base" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill={baseStroke} />
            </marker>
            <marker id="arrow-proposed" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill={proposedStroke} />
            </marker>
            <marker id="arrow-concurrent" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill={concurrentStroke} />
            </marker>
            <marker id="arrow-breach" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill={breachStroke} />
            </marker>
            <marker id="arrow-deny" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill={denyStroke} />
            </marker>
          </defs>

          {/* Dynamic Column Header Labels */}
          {columnMeta.map((col) => (
            <text
              key={col.label}
              x={col.x + 2}
              y={20}
              fontSize="9.5"
              fontWeight="700"
              letterSpacing="0.06em"
              fill={colHeaderColor}
            >
              {col.label}
            </text>
          ))}

          {/* Edges (non-breach underneath, breach on top) */}
          {edges
            .slice()
            .sort((a, b) => Number(a.isBreach) - Number(b.isBreach))
            .map((e) => {
              const { d, labelX, labelY } = computePath(e);
              const isDeny = e.rule.action === 'DENY';
              const isHovered = hoveredEdge?.id === e.id;
              const isDimmed =
                selectedZoneId !== null &&
                e.from.zone.id !== selectedZoneId &&
                e.to.zone.id !== selectedZoneId &&
                !e.isBreach;

              let stroke = baseStroke;
              let marker = 'url(#arrow-base)';
              let strokeWidth = 1.6;
              let dash: string | undefined;

              if (e.isBreach) {
                stroke = breachStroke;
                marker = 'url(#arrow-breach)';
                strokeWidth = e.isSelectedBreach ? 2.8 : 2.2;
              } else if (isDeny || e.isShadowed) {
                stroke = denyStroke;
                marker = 'url(#arrow-deny)';
                dash = '4 4';
                strokeWidth = 1.25;
              } else if (e.isConcurrent) {
                stroke = concurrentStroke;
                marker = 'url(#arrow-concurrent)';
                dash = '5 3';
                strokeWidth = 1.9;
              } else if (e.rule.origin === 'PROPOSED_RFC') {
                stroke = proposedStroke;
                marker = 'url(#arrow-proposed)';
                strokeWidth = 2;
              }

              const badgeW = Math.max(46, e.label.length * 6.2 + 12);
              const showBadge = e.isBreach || e.isConcurrent || e.rule.origin === 'PROPOSED_RFC' || isHovered;

              return (
                <g
                  key={e.id}
                  style={{ cursor: 'pointer', opacity: isDimmed ? 0.25 : 1 }}
                  onMouseEnter={() => setHoveredEdge(e)}
                  onMouseLeave={() => setHoveredEdge(null)}
                  onClick={() => {
                    if (e.findingId && onSelectFinding) {
                      onSelectFinding(e.findingId);
                    }
                  }}
                >
                  <path d={d} fill="none" stroke="transparent" strokeWidth={14} />
                  {e.isBreach && (
                    <path d={d} fill="none" stroke="rgba(201,55,44,0.14)" strokeWidth={7} />
                  )}
                  <path
                    d={d}
                    fill="none"
                    stroke={stroke}
                    strokeWidth={isHovered ? strokeWidth + 0.8 : strokeWidth}
                    strokeDasharray={e.isBreach ? undefined : dash}
                    className={e.isBreach ? 'edge-breach-animated' : undefined}
                    markerEnd={marker}
                  />
                  {showBadge && (
                    <g transform={`translate(${labelX}, ${labelY})`}>
                      <rect
                        x={-badgeW / 2}
                        y={-9}
                        width={badgeW}
                        height={17}
                        rx={4}
                        fill={
                          e.isBreach
                            ? isDark
                              ? '#42221f'
                              : '#ffeceb'
                            : e.isConcurrent
                              ? isDark
                                ? '#2b2442'
                                : '#f3f0ff'
                              : isDeny || e.isShadowed
                                ? isDark
                                  ? '#282e33'
                                  : '#f1f2f4'
                                : isDark
                                  ? '#22272b'
                                  : '#ffffff'
                        }
                        stroke={
                          e.isBreach
                            ? isDark
                              ? '#ae2e24'
                              : '#fd9891'
                            : e.isConcurrent
                              ? isDark
                                ? '#5e4db2'
                                : '#b8acf6'
                              : isDark
                                ? '#38414a'
                                : '#dcdfe4'
                        }
                        strokeWidth={1}
                      />
                      <text
                        textAnchor="middle"
                        y={2.5}
                        fontSize="9.5"
                        fontWeight={e.isBreach || e.isConcurrent ? '700' : '600'}
                        fontFamily="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
                        fill={
                          e.isBreach
                            ? breachStroke
                            : e.isConcurrent
                              ? concurrentStroke
                              : isDeny || e.isShadowed
                                ? colHeaderColor
                                : isDark
                                  ? '#b6c2cf'
                                  : '#172b4d'
                        }
                      >
                        {e.label}
                      </text>
                    </g>
                  )}
                </g>
              );
            })}

          {/* Zone Nodes */}
          {nodes.map((node) => {
            const palette = tierColors[node.zone.tier] ?? tierColors.APPLICATION;
            const inBreach = breachZoneIds.has(node.zone.id);
            const isSelected = selectedZoneId === node.zone.id;
            const cidrText = node.zone.cidrs[0] ?? 'unassigned';
            const tierTag = TIER_LABELS[node.zone.tier].toUpperCase();

            return (
              <g
                key={node.zone.id}
                transform={`translate(${node.x}, ${node.y})`}
                style={{ cursor: 'pointer' }}
                onClick={() =>
                  setSelectedZoneId((prev) => (prev === node.zone.id ? null : node.zone.id))
                }
              >
                <rect
                  width={NODE_W}
                  height={NODE_H}
                  rx={8}
                  fill={inBreach ? (isDark ? '#361f1d' : '#fff7f6') : palette.bg}
                  stroke={isSelected ? proposedStroke : inBreach ? breachStroke : palette.border}
                  strokeWidth={isSelected || inBreach ? 2 : 1.25}
                />
                <rect
                  x={9}
                  y={9}
                  width={Math.min(116, tierTag.length * 5.8 + 12)}
                  height={15}
                  rx={3}
                  fill={inBreach ? (isDark ? '#42221f' : '#ffeceb') : palette.badge}
                />
                <text
                  x={15}
                  y={19.5}
                  fontSize="8.8"
                  fontWeight="700"
                  fill={inBreach ? breachStroke : palette.badgeText}
                >
                  {tierTag}
                </text>
                <text
                  x={9}
                  y={41}
                  fontSize="12"
                  fontWeight="700"
                  fill={isDark ? '#dee4ea' : '#172b4d'}
                >
                  {node.zone.name.length > 20 ? `${node.zone.name.slice(0, 19)}...` : node.zone.name}
                </text>
                <text
                  x={9}
                  y={58}
                  fontSize="10.5"
                  fontFamily="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
                  fill={isDark ? '#9fadbc' : '#44546f'}
                >
                  {cidrText}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      <div className="canvas-tooltip">
        {hoveredEdge ? (
          <span>
            <strong>{hoveredEdge.rule.name}</strong> ({hoveredEdge.rule.origin.replace('_', ' ')}
            {hoveredEdge.rule.rfcIssueKey ? ` ${hoveredEdge.rule.rfcIssueKey}` : ''}):{' '}
            <span className="mono">
              {hoveredEdge.rule.sourceCidr} -&gt; {hoveredEdge.rule.destCidr} ({hoveredEdge.rule.protocol}/
              {hoveredEdge.rule.portRange})
            </span>
          </span>
        ) : selectedZoneId ? (
          <span>
            Filtering edges for zone <strong>{zones.find((z) => z.id === selectedZoneId)?.name}</strong>.{' '}
            <button type="button" className="btn btn-sm" onClick={() => setSelectedZoneId(null)}>
              Clear focus
            </button>
          </span>
        ) : (
          <span>Hover any rule edge to inspect exact CIDR/port match, or click a zone node to isolate paths.</span>
        )}
      </div>

      <div className="canvas-legend">
        <span className="legend-item">
          <span className="legend-swatch" style={{ background: breachStroke }} />
          Segmentation Breach Path
        </span>
        <span className="legend-item">
          <span className="legend-swatch" style={{ background: proposedStroke }} />
          Proposed RFC Rule
        </span>
        <span className="legend-item">
          <span className="legend-swatch" style={{ background: concurrentStroke }} />
          Concurrent Open RFC
        </span>
        <span className="legend-item">
          <span className="legend-swatch" style={{ background: baseStroke }} />
          Baseline Production Rule
        </span>
        <span className="legend-item">
          <span className="legend-swatch" style={{ background: denyStroke }} />
          DENY / Shadowed Rule
        </span>
      </div>
    </div>
  );
};
