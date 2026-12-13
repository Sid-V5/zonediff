import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  buildCabProofMarkdown,
  evaluateSegmentation,
  parseCidr,
  parsePortRange,
  type NetworkRule,
  type RegulatoryFrameworkId,
} from '../../../packages/core/src/index';
import {
  apiAttachProof,
  apiCreateRemediationTask,
  apiGetIssueState,
  apiImportConfig,
  apiLoadSingleIssuePreset,
  apiRecordWaiver,
  apiSaveRulesPatch,
  apiTriggerTwgSync,
  openJiraUrl,
  type IssueStateResponse,
} from './api';
import { TopologyCanvas } from './TopologyCanvas';

interface IssuePanelViewProps {
  isForge: boolean;
  issueKey?: string;
}

type DetailTab = 'rules' | 'anomalies' | 'twg' | 'proof';

export const IssuePanelView: React.FC<IssuePanelViewProps> = ({ isForge, issueKey }) => {
  const [state, setState] = useState<IssueStateResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [busyMsg, setBusyMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Interactive simulation draft state
  const [draftRules, setDraftRules] = useState<NetworkRule[]>([]);
  const [draftFramework, setDraftFramework] = useState<RegulatoryFrameworkId>('HIPAA_CLINICAL');
  const [includeConcurrentTwg, setIncludeConcurrentTwg] = useState(true);
  const [isDirty, setIsDirty] = useState(false);

  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<DetailTab>('rules');
  const [showImportModal, setShowImportModal] = useState(false);
  const [importText, setImportText] = useState('');
  const [importFilename, setImportFilename] = useState('custom-config.json');
  const [importFramework, setImportFramework] = useState<RegulatoryFrameworkId>('HIPAA_CLINICAL');
  const [importTeam, setImportTeam] = useState('Network Security');
  const [dragging, setDragging] = useState(false);

  // CAB waiver inline modal
  const [waiverFindingId, setWaiverFindingId] = useState<string | null>(null);
  const [waiverRationale, setWaiverRationale] = useState('');
  const [waiverDays, setWaiverDays] = useState(14);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await apiGetIssueState(isForge, issueKey);
      setState(data);
      if (data.registered && data.rfc) {
        setDraftRules(data.rfc.proposedRules);
        setDraftFramework(data.rfc.framework);
        setIsDirty(false);
        setSelectedFindingId(data.evaluation?.findings[0]?.id ?? null);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [isForge, issueKey]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // Live deterministic browser re-evaluation (<2ms on every CIDR/port/toggle edit)
  const liveEvaluation = useMemo(() => {
    if (!state?.registered || !state.rfc) return null;
    const concurrent = includeConcurrentTwg ? state.concurrentRules ?? [] : [];
    return evaluateSegmentation({
      framework: draftFramework,
      zones: state.rfc.zones,
      baselineRules: state.rfc.baselineRules,
      proposedRules: draftRules,
      concurrentRules: concurrent,
      unknownReferences: state.rfc.unknownReferences,
      waivers: state.rfc.waivers,
    });
  }, [state, draftFramework, draftRules, includeConcurrentTwg]);

  const proofMarkdown = useMemo(() => {
    if (!state?.registered || !state.rfc || !liveEvaluation) return '';
    return buildCabProofMarkdown({
      issueKey: state.rfc.issueKey,
      issueTitle: state.rfc.title,
      ownerTeam: state.rfc.ownerTeam,
      sourceLabel: state.rfc.sourceLabel,
      zones: state.rfc.zones,
      proposedRules: draftRules,
      concurrentRfcKeys: includeConcurrentTwg ? state.concurrentRfcKeys ?? [] : [],
      concurrentSource: state.twgContext.source,
      evaluation: liveEvaluation,
      waivers: state.rfc.waivers,
    });
  }, [state, draftRules, includeConcurrentTwg, liveEvaluation]);

  const updateDraftRule = (ruleId: string, patch: Partial<NetworkRule>) => {
    setDraftRules((prev) => prev.map((r) => (r.id === ruleId ? { ...r, ...patch } : r)));
    setIsDirty(true);
    setNotice(null);
  };

  const addDraftRule = () => {
    if (!state?.rfc || state.rfc.zones.length < 2) return;
    const src = state.rfc.zones[0];
    const dst = state.rfc.zones[state.rfc.zones.length - 1];
    const nextPriority = Math.max(10, ...draftRules.map((r) => r.priority)) + 10;
    const newRule: NetworkRule = {
      id: `custom-rule-${Date.now()}`,
      name: `Custom Rule (${src.name} -> ${dst.name})`,
      priority: nextPriority,
      action: 'DENY',
      sourceZoneId: src.id,
      destZoneId: dst.id,
      sourceCidr: src.cidrs[0] ?? '10.10.20.14/32',
      destCidr: dst.cidrs[0] ?? '10.40.8.20/32',
      protocol: 'tcp',
      portRange: '443',
      origin: 'PROPOSED_RFC',
      rfcIssueKey: state.rfc.issueKey,
      ownerTeam: state.rfc.ownerTeam,
      enabled: true,
    };
    setDraftRules((prev) => [...prev, newRule]);
    setIsDirty(true);
    setNotice('Added new proposed rule in simulator. Edit CIDR/action and click Save & Sync TWG to persist.');
  };

  const downloadProofMarkdown = () => {
    if (!state?.rfc || !proofMarkdown) return;
    const blob = new Blob([proofMarkdown], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `zonediff-proof-${state.rfc.issueKey}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const applySuggestedPatch = (patch: NonNullable<NonNullable<typeof liveEvaluation>['findings'][number]['suggestedPatch']>) => {
    if (patch.field === 'action') {
      updateDraftRule(patch.ruleId, { action: patch.recommendedValue as 'ALLOW' | 'DENY' });
    } else if (patch.field === 'enabled') {
      updateDraftRule(patch.ruleId, { enabled: patch.recommendedValue === 'true' });
    } else {
      updateDraftRule(patch.ruleId, { [patch.field]: patch.recommendedValue });
    }
    setNotice(`Simulated fix applied: ${patch.label}. Click "Save & Sync" to commit to Jira and Teamwork Graph.`);
  };

  const handleSavePatch = async () => {
    if (!state?.rfc) return;
    setBusyMsg('Saving patch & syncing Teamwork Graph...');
    setError(null);
    try {
      const res = await apiSaveRulesPatch(isForge, state.rfc.issueKey, draftRules, draftFramework);
      await refresh();
      if (res.syncRes?.connectionStatus === 'CONNECTED' && res.syncRes.ok === false) {
        setError(`Saved updated rules (${res.verdict}), but Teamwork Graph sync needs a retry: ${res.syncRes.message}`);
      } else if (res.syncRes?.connectionStatus === 'CONNECTED') {
        setNotice(`Saved updated rules (${res.verdict}). ${res.syncRes.message}`);
      } else {
        setNotice(`Saved updated rules (${res.verdict}).`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg(null);
    }
  };

  const handleLoadPreset = async (preset: 'hipaa_compositional' | 'aws_pci' | 'terraform_ot' | 'palo_alto_csv') => {
    if (!state?.issue.key) return;
    setBusyMsg('Loading regulated topology scenario...');
    setError(null);
    try {
      await apiLoadSingleIssuePreset(isForge, state.issue.key, preset);
      setNotice('Loaded scenario into Forge SQL and evaluated segmentation graph.');
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg(null);
    }
  };

  const handleImportSubmit = async (attachmentId?: string) => {
    if (!state?.issue.key) return;
    setBusyMsg('Parsing configuration and evaluating segmentation...');
    setError(null);
    try {
      const res = await apiImportConfig(isForge, {
        issueKey: state.issue.key,
        rawText: attachmentId ? undefined : importText,
        sourceLabel: importFilename,
        framework: importFramework,
        ownerTeam: importTeam,
        attachmentId,
      });
      setShowImportModal(false);
      setNotice(res.parseNotes.join(' '));
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg(null);
    }
  };

  const handleFilePick = async (file: File) => {
    const text = await file.text();
    setImportFilename(file.name);
    setImportText(text);
  };

  const handleAttachProof = async () => {
    if (!state?.rfc) return;
    setBusyMsg('Attaching SHA-256 CAB proof...');
    setError(null);
    try {
      const res = await apiAttachProof(isForge, state.rfc.issueKey);
      setNotice(`Attached ${res.filename} to ${state.rfc.issueKey} with SHA-256 verification digest.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg(null);
    }
  };

  const handleCreateRemediation = async (title: string, controlCode: string, hint: string) => {
    if (!state?.rfc) return;
    setBusyMsg('Creating Jira remediation task...');
    setError(null);
    try {
      const res = await apiCreateRemediationTask(isForge, {
        issueKey: state.rfc.issueKey,
        findingTitle: title,
        controlCode,
        remediationHint: hint,
      });
      setNotice(`Created Jira remediation task ${res.createdKey}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg(null);
    }
  };

  const handleWaiverSubmit = async () => {
    if (!state?.rfc || !waiverFindingId) return;
    setBusyMsg('Recording CAB waiver...');
    setError(null);
    try {
      const res = await apiRecordWaiver(isForge, {
        issueKey: state.rfc.issueKey,
        findingId: waiverFindingId,
        rationale: waiverRationale,
        daysValid: waiverDays,
      });
      setWaiverFindingId(null);
      setWaiverRationale('');
      await refresh();
      if (res.syncRes?.connectionStatus === 'CONNECTED' && res.syncRes.ok === false) {
        setError(`Recorded CAB waiver, but Teamwork Graph sync needs a retry: ${res.syncRes.message}`);
      } else {
        setNotice(
          res.syncRes?.connectionStatus === 'CONNECTED'
            ? `Recorded time-bound CAB waiver bound to the current SHA-256 proof digest. ${res.syncRes.message}`
            : 'Recorded time-bound CAB waiver bound to the current SHA-256 proof digest.'
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg(null);
    }
  };

  const handleManualTwgSync = async () => {
    if (!state?.issue.projectKey) return;
    setBusyMsg('Syncing proofs to Teamwork Graph...');
    setError(null);
    try {
      const res = await apiTriggerTwgSync(isForge, state.issue.projectKey);
      setNotice(res.message);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg(null);
    }
  };

  if (loading && !state) {
    return (
      <div className="app-shell issue-mode">
        <div className="panel">
          <div className="panel-body">Loading ZoneDiff segmentation analysis...</div>
        </div>
      </div>
    );
  }

  if (error && !state) {
    return (
      <div className="app-shell issue-mode">
        <div className="banner banner-danger">
          <span>{error}</span>
          <button type="button" className="btn btn-sm" onClick={() => void refresh()}>
            Retry
          </button>
        </div>
      </div>
    );
  }

  if (!state) return null;

  // Empty unregistered issue state
  if (!state.registered || !state.rfc || !liveEvaluation) {
    return (
      <div className="app-shell issue-mode" data-testid="empty-issue-panel">
        <div className="decision-bar">
          <div className="decision-left">
            <strong style={{ fontSize: 14 }}>ZoneDiff Network Segmentation CAB</strong>
            <span className="meta-chip mono">{state.issue.key}</span>
            <span className="meta-chip twg-live">
              TWG: {state.twgContext.source === 'TEAMWORK_GRAPH' ? 'Live Graph' : 'REST Fallback'} (
              {state.twgContext.spaceWorkItems.length} space items)
            </span>
          </div>
          <button type="button" className="btn btn-primary btn-sm" onClick={() => setShowImportModal(true)}>
            Import AWS / Terraform / CSV
          </button>
        </div>

        {error && <div className="banner banner-danger">{error}</div>}
        {notice && <div className="banner banner-info">{notice}</div>}

        <div className="panel">
          <div className="panel-header">
            <div>
              <h3 className="panel-title">No network RFC rules registered on {state.issue.key}</h3>
              <span className="panel-subtitle">
                Ordinary Jira tasks stay completely unblocked by the CAB gate. Load a regulated test scenario or drop a real AWS Security Group JSON, Terraform plan JSON, or Firewall CSV to analyze multi-hop reachability.
              </span>
            </div>
          </div>
          <div className="panel-body">
            <div className="preset-grid">
              <button
                type="button"
                className="preset-card"
                disabled={Boolean(busyMsg)}
                onClick={() => void handleLoadPreset('hipaa_compositional')}
              >
                <span className="preset-title">Hospital HIPAA Cross-RFC Breach</span>
                <span className="preset-meta">
                  Demonstrates 2-hop compositional breach across 10.10.0.0/16 + shadowed DENY rule + 1-click CIDR fix.
                </span>
              </button>
              <button
                type="button"
                className="preset-card"
                disabled={Boolean(busyMsg)}
                onClick={() => void handleLoadPreset('aws_pci')}
              >
                <span className="preset-title">Bank PCI-DSS AWS Security Groups</span>
                <span className="preset-meta">
                  Real AWS describe-security-groups JSON with 0.0.0.0/0 DMZ chain + fail-closed dynamic Prefix List.
                </span>
              </button>
              <button
                type="button"
                className="preset-card"
                disabled={Boolean(busyMsg)}
                onClick={() => void handleLoadPreset('terraform_ot')}
              >
                <span className="preset-title">Grid Utility Purdue OT Terraform Plan</span>
                <span className="preset-meta">
                  Real terraform show -json exposing IT-to-SCADA PLC Modbus/502 + computed after_unknown ref.
                </span>
              </button>
              <button
                type="button"
                className="preset-card"
                disabled={Boolean(busyMsg)}
                onClick={() => void handleLoadPreset('palo_alto_csv')}
              >
                <span className="preset-title">Palo Alto Firewall CSV (DENY Precedence)</span>
                <span className="preset-meta">
                  Verifies priority-10 DENY shadowing priority-20 ALLOW with clean VERIFIED_SAFE verdict.
                </span>
              </button>
            </div>

            {state.issue.attachments.length > 0 && (
              <div style={{ marginTop: 14, paddingTop: 12, borderTop: '1px solid var(--border)' }}>
                <div className="panel-subtitle" style={{ marginBottom: 6 }}>
                  Import directly from Jira attachments on {state.issue.key}:
                </div>
                <div className="decision-actions">
                  {state.issue.attachments.map((att) => (
                    <button
                      key={att.id}
                      type="button"
                      className="btn btn-sm"
                      disabled={Boolean(busyMsg)}
                      onClick={() => void handleImportSubmit(att.id)}
                    >
                      Import {att.filename} ({Math.max(1, Math.round(att.size / 1024))} KB)
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>

        {showImportModal && (
          <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Import network configuration">
            <div className="modal-card">
              <div className="panel-header">
                <h3 className="panel-title">Import AWS SG JSON, Terraform Plan JSON, or Firewall CSV</h3>
                <button type="button" className="btn btn-sm" onClick={() => setShowImportModal(false)}>
                  Close
                </button>
              </div>
              <div className="panel-body stack-sm">
                <div className="row-between">
                  <label>
                    Regulatory Pack:{' '}
                    <select
                      className="select-control"
                      value={importFramework}
                      onChange={(e) => setImportFramework(e.target.value as RegulatoryFrameworkId)}
                    >
                      {state.frameworks.map((fw) => (
                        <option key={fw.id} value={fw.id}>
                          {fw.shortLabel} ({fw.sector})
                        </option>
                      ))}
                    </select>
                  </label>
                  <input
                    className="input-control"
                    value={importTeam}
                    onChange={(e) => setImportTeam(e.target.value)}
                    placeholder="Owning team"
                  />
                </div>
                <div
                  className={`dropzone ${dragging ? 'dragging' : ''}`}
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDragging(true);
                  }}
                  onDragLeave={() => setDragging(false)}
                  onDrop={(e) => {
                    e.preventDefault();
                    setDragging(false);
                    const file = e.dataTransfer.files[0];
                    if (file) void handleFilePick(file);
                  }}
                >
                  <input
                    type="file"
                    accept=".json,.csv,.txt,.tfplan"
                    onChange={(e) => {
                      const file = e.target.files?.[0];
                      if (file) void handleFilePick(file);
                    }}
                  />
                  <textarea
                    rows={8}
                    className="input-control mono"
                    style={{ width: '100%' }}
                    placeholder="Or paste raw AWS SecurityGroups JSON, Terraform plan JSON, or Firewall CSV..."
                    value={importText}
                    onChange={(e) => setImportText(e.target.value)}
                  />
                </div>
                <div className="row-between">
                  <span className="panel-subtitle">Auto-detects format. Runs 100% inside Forge (zero egress).</span>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={!importText.trim() || Boolean(busyMsg)}
                    onClick={() => void handleImportSubmit()}
                  >
                    {busyMsg ? 'Analyzing...' : 'Parse & Evaluate'}
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    );
  }

  const allCanvasRules: NetworkRule[] = [
    ...state.rfc.baselineRules,
    ...draftRules,
    ...(includeConcurrentTwg ? state.concurrentRules ?? [] : []),
  ];

  const compositionalFindings = liveEvaluation.findings.filter((f) => f.isCompositional);

  return (
    <div className="app-shell issue-mode" data-testid="registered-issue-panel">
      {/* Decision Bar */}
      <div className="decision-bar">
        <div className="decision-left">
          <span
            className={`verdict-pill verdict-${liveEvaluation.verdict}`}
            data-testid="verdict-pill"
          >
            <span className="dot" />
            {liveEvaluation.verdict.replace('_', ' ')}
          </span>

          <select
            aria-label="Regulatory framework pack"
            className="select-control"
            value={draftFramework}
            onChange={(e) => {
              setDraftFramework(e.target.value as RegulatoryFrameworkId);
              setIsDirty(true);
            }}
          >
            {state.frameworks.map((fw) => (
              <option key={fw.id} value={fw.id}>
                {fw.shortLabel}
              </option>
            ))}
          </select>

          <label className="toggle-label" title="Overlay rules from concurrent open RFCs discovered across Teamwork Graph">
            <input
              type="checkbox"
              checked={includeConcurrentTwg}
              onChange={(e) => setIncludeConcurrentTwg(e.target.checked)}
            />
            Cross-RFC TWG Overlay ({state.concurrentRfcKeys?.length ?? 0})
          </label>

          <span className="meta-chip mono" title="Canonical SHA-256 segmentation proof digest">
            SHA-256: {liveEvaluation.proofDigestSha256.slice(0, 12)}
          </span>
        </div>

        <div className="decision-actions">
          {isDirty && (
            <>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  setDraftRules(state.rfc!.proposedRules);
                  setDraftFramework(state.rfc!.framework);
                  setIsDirty(false);
                }}
              >
                Reset
              </button>
              <button
                type="button"
                className="btn btn-ok btn-sm"
                data-testid="save-patch-btn"
                disabled={Boolean(busyMsg)}
                onClick={() => void handleSavePatch()}
              >
                Save &amp; Sync TWG
              </button>
            </>
          )}
          <button
            type="button"
            className="btn btn-sm"
            disabled={Boolean(busyMsg)}
            onClick={() => void handleAttachProof()}
          >
            Attach Proof (.md)
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              setShowImportModal(true);
              window.scrollTo({ top: 0, behavior: 'smooth' });
            }}
          >
            Import Config
          </button>
        </div>
      </div>

      {busyMsg && <div className="banner banner-info">{busyMsg}</div>}
      {error && <div className="banner banner-danger">{error}</div>}
      {notice && <div className="banner banner-ok">{notice}</div>}

      {/* Compositional Teamwork Graph Callout */}
      {compositionalFindings.length > 0 && (
        <div className="banner banner-danger" data-testid="compositional-banner">
          <div>
            <strong>
              {state.twgContext.source === 'TEAMWORK_GRAPH'
                ? 'Cross-RFC Compositional Breach Detected via Teamwork Graph:'
                : 'Cross-RFC Compositional Breach Detected across Concurrent Project RFCs:'}
            </strong>{' '}
            {compositionalFindings[0].summary}
          </div>
          {compositionalFindings[0].suggestedPatch && (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              data-testid="apply-top-fix-btn"
              onClick={() => applySuggestedPatch(compositionalFindings[0].suggestedPatch!)}
            >
              Simulate Fix: {compositionalFindings[0].suggestedPatch.recommendedValue}
            </button>
          )}
        </div>
      )}

      {/* Main Split: SVG Canvas + Findings Deck */}
      <div className="studio-grid">
        <TopologyCanvas
          zones={state.rfc.zones}
          rules={allCanvasRules}
          evaluation={liveEvaluation}
          selectedFindingId={selectedFindingId}
          onSelectFinding={setSelectedFindingId}
        />

        <div className="panel">
          <div className="panel-header">
            <div>
              <h3 className="panel-title">
                Segmentation Findings ({liveEvaluation.findings.length})
              </h3>
              <span className="panel-subtitle">
                {liveEvaluation.unknownReferences.length} fail-closed unknown(s) |{' '}
                {liveEvaluation.anomalies.length} hygiene anomaly(ies)
              </span>
            </div>
          </div>
          <div className="panel-body">
            {liveEvaluation.findings.length === 0 && liveEvaluation.unknownReferences.length === 0 ? (
              <div className="banner banner-ok" data-testid="verified-safe-card">
                <div>
                  <strong>Segmentation Verified Safe</strong>
                  <div style={{ fontSize: 12, marginTop: 2 }}>
                    Zero direct, transitive, or cross-RFC boundary violations detected across{' '}
                    {liveEvaluation.totalRulesEvaluated} evaluated rules. Ready for CAB transition.
                  </div>
                </div>
              </div>
            ) : (
              <div className="findings-list">
                {liveEvaluation.findings.map((f) => {
                  const zoneName = (id: string) =>
                    state.rfc!.zones.find((z) => z.id === id)?.name ?? id;
                  const isSelected = selectedFindingId === f.id;
                  const activeWaiver = state.rfc!.waivers.find(
                    (w) =>
                      w.findingId === f.id &&
                      w.proofDigestAtWaiver === liveEvaluation.proofDigestSha256 &&
                      (!Number.isFinite(Date.parse(w.expiresAt)) || Date.parse(w.expiresAt) > Date.now())
                  );
                  const isWaiverFormOpen = waiverFindingId === f.id;
                  return (
                    <div
                      key={f.id}
                      className={`finding-card ${activeWaiver ? 'waived' : f.severity === 'CRITICAL' ? 'critical' : ''} ${isSelected ? 'selected' : ''}`}
                      onClick={() => setSelectedFindingId(f.id)}
                      role="button"
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') setSelectedFindingId(f.id);
                      }}
                    >
                      <div className="finding-head">
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                          <span className={`finding-code ${f.isCompositional ? 'compositional' : ''}`}>
                            {f.controlCode}
                          </span>
                          {activeWaiver && (
                            <span className="finding-code waived" data-testid="finding-waived-badge">
                              WAIVED
                            </span>
                          )}
                        </div>
                        <span className="panel-subtitle mono">
                          {f.isCompositional
                            ? `COMPOSITIONAL (${f.involvedRfcKeys.join(' + ')})`
                            : f.isMultiHop
                              ? `${f.hops.length}-HOP TRANSITIVE`
                              : f.kind.replace(/_/g, ' ')}
                        </span>
                      </div>
                      <h4 className="finding-title">{f.title}</h4>
                      <div className="finding-path mono">
                        {f.pathZoneIds.map(zoneName).join(' -> ')}
                      </div>
                      <div style={{ fontSize: 12, color: 'var(--ink-secondary)' }}>{f.summary}</div>
                      {activeWaiver && (
                        <div className="panel-subtitle" style={{ color: 'var(--ok)', fontWeight: 500 }}>
                          Waived by {activeWaiver.approverName} until {activeWaiver.expiresAt.slice(0, 10)}: &ldquo;
                          {activeWaiver.rationale}&rdquo;
                        </div>
                      )}
                      <div className="finding-actions">
                        {f.suggestedPatch && (
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            onClick={(e) => {
                              e.stopPropagation();
                              applySuggestedPatch(f.suggestedPatch!);
                            }}
                          >
                            {f.suggestedPatch.label}
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={Boolean(busyMsg)}
                          onClick={(e) => {
                            e.stopPropagation();
                            void handleCreateRemediation(f.title, f.controlCode, f.remediationHint);
                          }}
                        >
                          File Jira Task
                        </button>
                        {!activeWaiver && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={(e) => {
                              e.stopPropagation();
                              setWaiverFindingId(isWaiverFormOpen ? null : f.id);
                            }}
                          >
                            {isWaiverFormOpen ? 'Cancel Waiver' : 'Record Waiver'}
                          </button>
                        )}
                      </div>

                      {isWaiverFormOpen && !activeWaiver && (
                        <div
                          className="inline-waiver-box stack-sm"
                          onClick={(e) => e.stopPropagation()}
                          onKeyDown={(e) => e.stopPropagation()}
                          role="region"
                          aria-label="Record CAB waiver"
                        >
                          <div className="panel-subtitle">
                            Bound to SHA-256{' '}
                            <span className="mono">{liveEvaluation.proofDigestSha256.slice(0, 16)}</span>. Any rule edit
                            automatically invalidates this waiver.
                          </div>
                          <textarea
                            rows={3}
                            className="input-control"
                            style={{ width: '100%' }}
                            placeholder="Compensating control rationale (minimum 10 characters)..."
                            value={waiverRationale}
                            onChange={(e) => setWaiverRationale(e.target.value)}
                          />
                          <div className="row-between">
                            <label>
                              Expiry (days):{' '}
                              <input
                                type="number"
                                min={1}
                                max={90}
                                className="inline-input port"
                                value={waiverDays}
                                onChange={(e) => setWaiverDays(Number(e.target.value))}
                              />
                            </label>
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              disabled={waiverRationale.trim().length < 10 || Boolean(busyMsg)}
                              onClick={() => void handleWaiverSubmit()}
                            >
                              Sign CAB Waiver
                            </button>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}

                {liveEvaluation.unknownReferences.map((unk) => (
                  <div key={unk.id} className="banner banner-warn">
                    <div>
                      <strong>Fail-Closed Unmodeled Reference: </strong>
                      <span className="mono">{unk.token}</span>
                      <div style={{ fontSize: 12, marginTop: 2 }}>{unk.reason}</div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Bottom Tabbed Inspector */}
      <div className="panel">
        <div className="tabs-bar" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'rules'}
            className={`tab-btn ${activeTab === 'rules' ? 'active' : ''}`}
            onClick={() => setActiveTab('rules')}
          >
            Inline Rule Simulator ({draftRules.length} proposed)
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'anomalies'}
            className={`tab-btn ${activeTab === 'anomalies' ? 'active' : ''}`}
            onClick={() => setActiveTab('anomalies')}
          >
            Shadowed &amp; Unknowns ({liveEvaluation.anomalies.length + liveEvaluation.unknownReferences.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'twg'}
            className={`tab-btn ${activeTab === 'twg' ? 'active' : ''}`}
            onClick={() => setActiveTab('twg')}
          >
            Teamwork Graph &amp; Context ({state.twgContext.source === 'TEAMWORK_GRAPH' ? 'Live' : 'Fallback'})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'proof'}
            className={`tab-btn ${activeTab === 'proof' ? 'active' : ''}`}
            onClick={() => setActiveTab('proof')}
          >
            CAB Proof &amp; Waivers ({state.rfc.waivers.length})
          </button>
        </div>

        <div className="panel-body">
          {activeTab === 'rules' && (
            <div className="stack-sm">
              <div className="row-between">
                <span className="panel-subtitle">
                  Edit any CIDR, port, or action inline to test segmentation changes in real time. Malformed CIDRs fail closed to MANUAL REVIEW.
                </span>
                <button type="button" className="btn btn-sm" onClick={addDraftRule}>
                  + Add Rule
                </button>
              </div>
              <div className="data-table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Active</th>
                      <th>Pri</th>
                      <th>Rule</th>
                      <th>Action</th>
                      <th>Source CIDR</th>
                      <th>Dest CIDR</th>
                      <th>Port</th>
                      <th>Origin</th>
                    </tr>
                  </thead>
                  <tbody>
                    {draftRules.map((r) => {
                      const badSrc = r.enabled !== false && !parseCidr(r.sourceCidr);
                      const badDst = r.enabled !== false && !parseCidr(r.destCidr);
                      const badPort = r.enabled !== false && !parsePortRange(r.portRange);
                      return (
                        <tr key={r.id}>
                          <td>
                            <input
                              type="checkbox"
                              aria-label={`Toggle ${r.name}`}
                              checked={r.enabled !== false}
                              onChange={(e) => updateDraftRule(r.id, { enabled: e.target.checked })}
                            />
                          </td>
                          <td className="mono">{r.priority}</td>
                          <td>
                            <strong>{r.name}</strong>
                            <div className="panel-subtitle">
                              {state.rfc!.zones.find((z) => z.id === r.sourceZoneId)?.name ?? r.sourceZoneId} -&gt;{' '}
                              {state.rfc!.zones.find((z) => z.id === r.destZoneId)?.name ?? r.destZoneId}
                            </div>
                          </td>
                          <td>
                            <select
                              aria-label={`Action for ${r.name}`}
                              className="select-control"
                              value={r.action}
                              onChange={(e) =>
                                updateDraftRule(r.id, { action: e.target.value as 'ALLOW' | 'DENY' })
                              }
                            >
                              <option value="ALLOW">ALLOW</option>
                              <option value="DENY">DENY</option>
                            </select>
                          </td>
                          <td>
                            <input
                              aria-label={`Source CIDR for ${r.name}`}
                              aria-invalid={badSrc}
                              className={`inline-input ${badSrc ? 'invalid' : ''}`}
                              value={r.sourceCidr}
                              onChange={(e) => updateDraftRule(r.id, { sourceCidr: e.target.value })}
                            />
                          </td>
                          <td>
                            <input
                              aria-label={`Destination CIDR for ${r.name}`}
                              aria-invalid={badDst}
                              className={`inline-input ${badDst ? 'invalid' : ''}`}
                              value={r.destCidr}
                              onChange={(e) => updateDraftRule(r.id, { destCidr: e.target.value })}
                            />
                          </td>
                          <td>
                            <input
                              aria-label={`Port for ${r.name}`}
                              aria-invalid={badPort}
                              className={`inline-input port ${badPort ? 'invalid' : ''}`}
                              value={r.portRange}
                              onChange={(e) => updateDraftRule(r.id, { portRange: e.target.value })}
                            />
                          </td>
                          <td>
                            <span className="meta-chip mono">{state.rfc!.issueKey}</span>
                          </td>
                        </tr>
                      );
                    })}
                    {includeConcurrentTwg &&
                      (state.concurrentRules ?? []).map((r) => (
                        <tr key={`conc-${r.id}`} style={{ background: 'var(--purple-bg)' }}>
                          <td className="mono">-</td>
                          <td className="mono">{r.priority}</td>
                          <td>
                            <strong>{r.name}</strong>
                            <div className="panel-subtitle">Concurrent open RFC rule (read-only)</div>
                          </td>
                          <td className="mono">{r.action}</td>
                          <td className="mono">{r.sourceCidr}</td>
                          <td className="mono">{r.destCidr}</td>
                          <td className="mono">
                            {r.protocol}/{r.portRange}
                          </td>
                          <td>
                            <span className="meta-chip compositional mono">{r.rfcIssueKey}</span>
                          </td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {activeTab === 'anomalies' && (
            <div className="stack-sm">
              {liveEvaluation.anomalies.length === 0 && liveEvaluation.unknownReferences.length === 0 && (
                <div className="panel-subtitle">No shadowed rules, duplicates, or unresolved dynamic references.</div>
              )}
              {liveEvaluation.anomalies.map((a) => (
                <div key={a.id} className="banner banner-warn">
                  <div>
                    <strong className="mono">[{a.kind}]</strong> {a.reason}
                  </div>
                </div>
              ))}
              {liveEvaluation.unknownReferences.map((u) => (
                <div key={u.id} className="banner banner-danger">
                  <div>
                    <strong className="mono">[UNMODELED: {u.token}]</strong> {u.reason}
                  </div>
                </div>
              ))}
            </div>
          )}

          {activeTab === 'twg' && (
            <div className="stack-sm" data-testid="twg-inspector">
              <div className="row-between">
                <div>
                  <strong>
                    Teamwork Graph Connector (<code className="mono">graph:connector</code>)
                  </strong>
                  <div className="panel-subtitle">{state.twgSync.message}</div>
                  <div className="panel-subtitle">
                    Mirrors workspace-visible IT zone CIDRs, verdicts, and SHA-256 digests only (zero issue descriptions
                    or personal data).
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={Boolean(busyMsg)}
                  onClick={() => void handleManualTwgSync()}
                >
                  Mirror Proof to Teamwork Graph
                </button>
              </div>

              <div className="banner banner-info">
                <div>
                  <strong>
                    Consumption API (<code className="mono">requestTeamworkGraph</code>):{' '}
                  </strong>
                  <span className="mono">{state.twgContext.source}</span> | Work items:{' '}
                  <span className="mono">{state.twgContext.workItemsSource ?? state.twgContext.source}</span> | Teams:{' '}
                  <span className="mono">{state.twgContext.teamsSource ?? state.twgContext.source}</span> | Links:{' '}
                  <span className="mono">{state.twgContext.linksSource ?? state.twgContext.source}</span> | Queries:{' '}
                  <span className="mono">{state.twgContext.queriesExecuted.join(', ')}</span>
                </div>
              </div>

              <div className="preset-grid">
                <div className="panel">
                  <div className="panel-header">
                    <span className="panel-title">Atlassian Teams ({state.twgContext.spaceTeams.length})</span>
                  </div>
                  <div className="panel-body stack-sm">
                    {state.twgContext.spaceTeams.length === 0 ? (
                      <span className="panel-subtitle">No teams linked to this space yet.</span>
                    ) : (
                      state.twgContext.spaceTeams.map((t) => (
                        <span key={t.id} className="meta-chip">
                          {t.name}
                        </span>
                      ))
                    )}
                  </div>
                </div>

                <div className="panel">
                  <div className="panel-header">
                    <span className="panel-title">
                      Concurrent RFCs in Space ({state.concurrentRfcs?.length ?? 0})
                    </span>
                  </div>
                  <div className="panel-body stack-sm">
                    {(state.concurrentRfcs ?? []).length === 0 ? (
                      <span className="panel-subtitle">No sibling ZoneDiff RFCs in this project yet.</span>
                    ) : (
                      (state.concurrentRfcs ?? []).map((sib) => (
                        <div key={sib.issueKey} className="row-between">
                          <a
                            href={`${state.siteOrigin}/browse/${sib.issueKey}`}
                            className="link-btn mono"
                            onClick={(e) => {
                              e.preventDefault();
                              void openJiraUrl(`${state.siteOrigin}/browse/${sib.issueKey}`, isForge);
                            }}
                          >
                            {sib.issueKey}
                          </a>
                          <span className="panel-subtitle">{sib.ownerTeam}</span>
                        </div>
                      ))
                    )}
                  </div>
                </div>

                <div className="panel">
                  <div className="panel-header">
                    <span className="panel-title">
                      Linked PRs, Deploys &amp; Runbooks (
                      {state.twgContext.linkedPullRequests.length +
                        state.twgContext.linkedDeployments.length +
                        state.issue.remoteLinks.length}
                      )
                    </span>
                  </div>
                  <div className="panel-body stack-sm">
                    {state.twgContext.linkedPullRequests.map((pr) => (
                      <div key={pr.id} className="panel-subtitle">
                        PR: {pr.title} ({pr.state})
                      </div>
                    ))}
                    {state.twgContext.linkedDeployments.map((dep) => (
                      <div key={dep.id} className="panel-subtitle">
                        Deploy: {dep.title} ({dep.state})
                      </div>
                    ))}
                    {state.issue.remoteLinks.map((rl) => (
                      <div key={rl.id} className="panel-subtitle">
                        {rl.isConfluence ? 'Confluence Runbook: ' : 'Link: '}
                        {rl.title}
                      </div>
                    ))}
                    {state.twgContext.linkedPullRequests.length === 0 &&
                      state.twgContext.linkedDeployments.length === 0 &&
                      state.issue.remoteLinks.length === 0 && (
                        <span className="panel-subtitle">No external PRs or runbooks linked to this RFC.</span>
                      )}
                  </div>
                </div>
              </div>

              {state.twgContext.diagnostics.length > 0 && (
                <details className="diag-details">
                  <summary>Technical diagnostics ({state.twgContext.diagnostics.length})</summary>
                  <div className="panel-subtitle mono" style={{ marginTop: 6 }}>
                    {state.twgContext.diagnostics.join(' | ')}
                  </div>
                </details>
              )}
            </div>
          )}

          {activeTab === 'proof' && (
            <div className="stack-sm">
              <div className="row-between">
                <span className="panel-subtitle">
                  Canonical SHA-256 Digest: <code className="mono">{liveEvaluation.proofDigestSha256}</code>
                </span>
                <button type="button" className="btn btn-sm" onClick={downloadProofMarkdown}>
                  Download Proof (.md)
                </button>
              </div>
              {state.rfc.waivers.length > 0 && (
                <div className="stack-sm">
                  <strong>Recorded CAB Waivers</strong>
                  {state.rfc.waivers.map((w) => {
                    const expired = Number.isFinite(Date.parse(w.expiresAt)) && Date.parse(w.expiresAt) <= Date.now();
                    const active = !expired && w.proofDigestAtWaiver === liveEvaluation.proofDigestSha256;
                    const statusLabel = expired
                      ? 'EXPIRED'
                      : active
                        ? 'ACTIVE'
                        : 'SUPERSEDED BY RULE EDIT';
                    return (
                      <div key={w.id} className={`banner ${active ? 'banner-ok' : 'banner-warn'}`}>
                        <div>
                          <strong className="mono">{w.findingId}</strong> approved by {w.approverName} (expires{' '}
                          {w.expiresAt.slice(0, 10)}) | <strong>{statusLabel}</strong>
                          <div style={{ fontSize: 12 }}>{w.rationale}</div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
              <pre className="code-preview">{proofMarkdown}</pre>
            </div>
          )}
        </div>
      </div>

      {/* Import Modal */}
      {showImportModal && (
        <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Import network configuration">
          <div className="modal-card">
            <div className="panel-header">
              <h3 className="panel-title">Import Network Config onto {state.issue.key}</h3>
              <button type="button" className="btn btn-sm" onClick={() => setShowImportModal(false)}>
                Close
              </button>
            </div>
            <div className="panel-body stack-sm">
              <div className="row-between">
                <select
                  className="select-control"
                  value={importFramework}
                  onChange={(e) => setImportFramework(e.target.value as RegulatoryFrameworkId)}
                >
                  {state.frameworks.map((fw) => (
                    <option key={fw.id} value={fw.id}>
                      {fw.shortLabel}
                    </option>
                  ))}
                </select>
                <div className="decision-actions">
                  <button type="button" className="btn btn-sm" onClick={() => void handleLoadPreset('aws_pci')}>
                    Load AWS PCI Sample
                  </button>
                  <button type="button" className="btn btn-sm" onClick={() => void handleLoadPreset('terraform_ot')}>
                    Load Terraform OT Sample
                  </button>
                  <button type="button" className="btn btn-sm" onClick={() => void handleLoadPreset('palo_alto_csv')}>
                    Load Palo Alto CSV
                  </button>
                </div>
              </div>
              <div
                className={`dropzone ${dragging ? 'dragging' : ''}`}
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragging(true);
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setDragging(false);
                  const file = e.dataTransfer.files[0];
                  if (file) void handleFilePick(file);
                }}
              >
                <input
                  type="file"
                  accept=".json,.csv,.txt,.tfplan"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (file) void handleFilePick(file);
                  }}
                />
                <textarea
                  rows={7}
                  className="input-control mono"
                  style={{ width: '100%' }}
                  placeholder="Paste AWS SecurityGroups JSON, Terraform plan JSON, or Firewall CSV..."
                  value={importText}
                  onChange={(e) => setImportText(e.target.value)}
                />
              </div>
              <div className="row-between">
                <span className="panel-subtitle">Replaces current proposed rules for {state.issue.key}.</span>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={!importText.trim() || Boolean(busyMsg)}
                  onClick={() => void handleImportSubmit()}
                >
                  Parse &amp; Evaluate
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
