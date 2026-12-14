import React, { useCallback, useEffect, useState } from 'react';
import {
  apiGetProjectState,
  apiSeedDemoWorkspace,
  apiTriggerTwgSync,
  openJiraUrl,
  type ProjectStateResponse,
} from './api';

interface ProjectPageViewProps {
  isForge: boolean;
  projectKey?: string;
}

export const ProjectPageView: React.FC<ProjectPageViewProps> = ({ isForge, projectKey }) => {
  const [state, setState] = useState<ProjectStateResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [busyMsg, setBusyMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await apiGetProjectState(isForge, projectKey);
      setState(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [isForge, projectKey]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const handleSeed = async () => {
    if (!state) return;
    setBusyMsg('Creating 3 real CAB RFC issues in Jira and running cross-RFC graph solver...');
    setError(null);
    try {
      const res = await apiSeedDemoWorkspace(isForge, state.project.key);
      const syncTail =
        res.syncRes?.connectionStatus === 'CONNECTED' ? ` ${res.syncRes.message}` : '';
      setNotice(
        `Seeded ${res.createdKeys.join(', ')}. Open ${res.breachIssueKey} to inspect the live Cross-RFC Compositional Breach.${syncTail}`
      );
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg(null);
    }
  };

  const handleSync = async () => {
    if (!state) return;
    setBusyMsg('Mirroring CAB proofs and security zones to Teamwork Graph...');
    setError(null);
    try {
      const res = await apiTriggerTwgSync(isForge, state.project.key);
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
      <div className="app-shell">
        <div className="panel">
          <div className="panel-body">Loading ZoneDiff CAB Register...</div>
        </div>
      </div>
    );
  }

  if (!state) {
    return (
      <div className="app-shell">
        <div className="banner banner-danger">
          <span>{error ?? 'Failed to load CAB Register.'}</span>
          <button type="button" className="btn btn-sm" onClick={() => void refresh()}>
            Retry
          </button>
        </div>
      </div>
    );
  }

  const blockedCount = state.rfcs.filter((r) => r.verdict === 'BLOCKED').length;
  const safeCount = state.rfcs.filter((r) => r.verdict === 'VERIFIED_SAFE' || r.verdict === 'WAIVED').length;

  return (
    <div className="app-shell" data-testid="project-register-page">
      <div className="decision-bar">
        <div className="decision-left">
          <div>
            <h2 style={{ margin: 0, fontSize: 16, fontWeight: 600 }}>ZoneDiff CAB Register</h2>
            <span className="panel-subtitle">
              {state.project.name} ({state.project.key})
            </span>
          </div>
        </div>
        <div className="decision-actions">
          <button
            type="button"
            className="btn"
            disabled={Boolean(busyMsg)}
            onClick={() => void handleSync()}
          >
            Mirror to Teamwork Graph
          </button>
          <button
            type="button"
            className="btn btn-primary"
            data-testid="seed-workspace-btn"
            disabled={Boolean(busyMsg)}
            onClick={() => void handleSeed()}
          >
            Seed Northstar Clinical CAB (3 RFCs)
          </button>
        </div>
      </div>

      {busyMsg && <div className="banner banner-info">{busyMsg}</div>}
      {error && <div className="banner banner-danger">{error}</div>}
      {notice && <div className="banner banner-ok">{notice}</div>}

      {/* Summary Metrics */}
      <div className="metrics-strip">
        <div className="metric-tile">
          <div className="metric-label">Registered RFCs</div>
          <div className="metric-value">{state.rfcs.length}</div>
        </div>
        <div className="metric-tile">
          <div className="metric-label">Blocked by CAB Gate</div>
          <div className={`metric-value ${blockedCount > 0 ? 'danger' : ''}`}>{blockedCount}</div>
        </div>
        <div className="metric-tile">
          <div className="metric-label">Cross-RFC Collisions</div>
          <div className={`metric-value ${state.compositionalCollisions.length > 0 ? 'purple' : ''}`}>
            {state.compositionalCollisions.length}
          </div>
        </div>
        <div className="metric-tile">
          <div className="metric-label">Verified / Waived</div>
          <div className="metric-value ok">{safeCount}</div>
        </div>
        <div className="metric-tile">
          <div className="metric-label">TWG Indexed Objects</div>
          <div className="metric-value">{state.twgSync.objectsSynced}</div>
        </div>
      </div>

      {/* Cross-RFC Compositional Collisions Banner */}
      {state.compositionalCollisions.length > 0 && (
        <div className="banner banner-danger" data-testid="project-collision-alert">
          <div>
            <strong>Active Cross-RFC Compositional Segmentation Collision:</strong>{' '}
            {state.compositionalCollisions.map((c) => (
              <div key={`${c.rfcKeys.join('+')}-${c.controlCode}`} style={{ marginTop: 4 }}>
                <span className="mono">[{c.controlCode}]</span>{' '}
                <strong>{c.rfcKeys.join(' + ')}</strong> jointly open path{' '}
                <span className="mono">{c.pathNames}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* RFC Table */}
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">Active Network Change Requests ({state.rfcs.length})</h3>
        </div>
        {state.rfcs.length === 0 ? (
          <div className="panel-body">
            <div className="panel-subtitle">
              No RFCs registered in {state.project.key} yet. Click{' '}
              <strong>Seed Northstar Clinical CAB (3 RFCs)</strong> above to create 3 real Jira RFC issues (including a
              live cross-RFC HIPAA compositional breach), or open any Jira issue to upload AWS Security Group JSON,
              Terraform plan JSON, or Firewall CSV.
            </div>
          </div>
        ) : (
          <div className="data-table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>RFC Issue</th>
                  <th>Change Summary</th>
                  <th>Owner Team</th>
                  <th>Pack</th>
                  <th>Findings</th>
                  <th>Verdict</th>
                  <th>Proof SHA-256</th>
                  <th>TWG Index</th>
                </tr>
              </thead>
              <tbody>
                {state.rfcs.map((r) => (
                  <tr key={r.issueKey}>
                    <td>
                      <a
                        href={`${state.siteOrigin}/browse/${r.issueKey}`}
                        className="link-btn mono"
                        onClick={(e) => {
                          e.preventDefault();
                          void openJiraUrl(`${state.siteOrigin}/browse/${r.issueKey}`, isForge);
                        }}
                      >
                        {r.issueKey}
                      </a>
                    </td>
                    <td>
                      <strong>{r.title}</strong>
                      {r.topFinding && (
                        <div className="panel-subtitle">{r.topFinding}</div>
                      )}
                    </td>
                    <td>{r.ownerTeam}</td>
                    <td className="mono">{r.framework}</td>
                    <td className="mono">
                      {r.findingCount}
                      {r.compositionalCount > 0 && (
                        <span className="meta-chip compositional" style={{ marginLeft: 6 }}>
                          Cross-RFC
                        </span>
                      )}
                    </td>
                    <td>
                      <span className={`verdict-pill verdict-${r.verdict}`}>
                        {r.verdict.replace('_', ' ')}
                      </span>
                    </td>
                    <td className="mono">{r.proofDigest.slice(0, 12)}</td>
                    <td>
                      {r.twgSyncedAt ? (
                        <span className="status-text status-ok">Indexed</span>
                      ) : (
                        <span className="status-text">Pending</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Teamwork Graph Status Panel */}
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">Teamwork Graph Integration Status</h3>
          <span className={`meta-chip ${state.twgSync.connectionStatus === 'CONNECTED' ? 'twg-live' : ''}`}>
            {state.twgSync.connectionStatus === 'CONNECTED' ? 'CONNECTED' : 'AWAITING CONNECTION'}
          </span>
        </div>
        <div className="panel-body stack-sm">
          <div>{state.twgSync.message}</div>
          <div className="panel-subtitle">
            Read source: <strong className="mono">{state.twgContext.source}</strong> · Space work items:{' '}
            <strong>{state.twgContext.spaceWorkItems.length}</strong> · Linked Atlassian Teams:{' '}
            <strong>{state.twgContext.spaceTeams.length}</strong>
          </div>
          {state.twgSync.connectionStatus !== 'CONNECTED' && (
            <div className="banner banner-info">
              <span>
                Enable connector in <strong>Atlassian Administration -&gt; Apps -&gt; Sites -&gt; Connected apps -&gt; ZoneDiff -&gt; Connections</strong> to index proofs in Rovo Search.
              </span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
