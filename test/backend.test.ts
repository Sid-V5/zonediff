import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  DEMO_SCENARIOS,
  HOSPITAL_BASELINE_RULES,
  HOSPITAL_HIPAA_ZONES,
  buildCabProofMarkdown,
  evaluateSegmentation,
} from '../packages/core/src/index';
import type { RfcRecord } from '../packages/core/src/types';

const { mockSqlPrepare, mockSqlExecuteDDL, mockKvsGet, mockKvsSet, mockKvsDelete, mockRequestTeamworkGraph, mockRequestJira, mockSetObjects } =
  vi.hoisted(() => ({
    mockSqlPrepare: vi.fn(),
    mockSqlExecuteDDL: vi.fn(),
    mockKvsGet: vi.fn(),
    mockKvsSet: vi.fn(),
    mockKvsDelete: vi.fn(),
    mockRequestTeamworkGraph: vi.fn(),
    mockRequestJira: vi.fn(),
    mockSetObjects: vi.fn(),
  }));

vi.mock('@forge/sql', () => ({
  default: {
    prepare: mockSqlPrepare,
    executeDDL: mockSqlExecuteDDL,
  },
}));

vi.mock('@forge/kvs', () => ({
  kvs: {
    get: mockKvsGet,
    set: mockKvsSet,
    delete: mockKvsDelete,
  },
}));

vi.mock('@forge/api', () => ({
  default: {
    asUser: () => ({
      requestTeamworkGraph: mockRequestTeamworkGraph,
      requestJira: mockRequestJira,
    }),
    asApp: () => ({
      requestJira: mockRequestJira,
    }),
  },
  // Mirror @forge/api safeUrl.js query encoding so raw query strings fail tests immediately
  route: (strings: TemplateStringsArray, ...values: unknown[]) => {
    let mode: 'path' | 'query' = 'path';
    let out = '';
    for (let i = 0; i < strings.length; i++) {
      const frag = strings[i];
      if (frag.includes('?') || frag.includes('#')) mode = 'query';
      out += frag;
      if (i < values.length) {
        const val = values[i];
        if (mode === 'query') {
          out += val instanceof URLSearchParams ? val.toString() : encodeURIComponent(String(val ?? ''));
        } else {
          out += String(val ?? '');
        }
      }
    }
    return out;
  },
}));

vi.mock('@forge/teamwork-graph', () => ({
  graph: {
    setObjects: mockSetObjects,
  },
  types: {
    OperationType: { NORMAL: 'NORMAL', BACKFILL: 'BACKFILL' },
  },
}));

import * as jira from '../src/jira';
import * as store from '../src/store';
import {
  applyTwgSyncTimestamps,
  fetchTeamworkGraphContext,
  handleConnectorLifecycleEvent,
  syncRfcsToTeamworkGraphConnector,
} from '../src/twg';
import { runCabWorkflowValidator } from '../src/validator';

function makeRfc(issueKey: string, proposedRules: RfcRecord['proposedRules'], waivers: RfcRecord['waivers'] = [], unknowns: RfcRecord['unknownReferences'] = []): RfcRecord {
  return {
    issueKey,
    projectKey: 'CAB',
    title: `RFC ${issueKey}`,
    ownerTeam: 'Clinical Data Platform',
    framework: 'HIPAA_CLINICAL',
    sourceFormat: 'zonediff_json',
    sourceLabel: 'sample.json',
    zones: HOSPITAL_HIPAA_ZONES,
    baselineRules: HOSPITAL_BASELINE_RULES,
    proposedRules: proposedRules.map((r) => ({ ...r, rfcIssueKey: issueKey })),
    unknownReferences: unknowns,
    waivers,
    lastVerdict: 'BLOCKED',
    lastProofDigest: 'abc',
    updatedAt: '2026-12-13T10:00:00.000Z',
  };
}

describe('Forge backend: workflow validator and Teamwork Graph integration', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockSqlExecuteDDL.mockResolvedValue({ rows: [] });
    mockKvsGet.mockResolvedValue(undefined);
    mockKvsSet.mockResolvedValue(undefined);
  });

  it('allows unrelated ordinary Jira tasks to transition freely through the CAB workflow validator', async () => {
    mockSqlPrepare.mockReturnValue({
      bindParams: () => ({ execute: async () => ({ rows: [] }) }),
      execute: async () => ({ rows: [] }),
    });
    const res = await runCabWorkflowValidator({ issue: { key: 'CAB-999' } });
    expect(res.result).toBe(true);
    expect(res.errorMessage).toBeUndefined();
  });

  it('blocks transition when cross-RFC compositional HIPAA breach exists across project RFCs', async () => {
    const scenario = DEMO_SCENARIOS[0];
    const rfcA = makeRfc('CAB-12', scenario.rfcs[0].proposedRules);
    const rfcB = makeRfc('CAB-14', scenario.rfcs[1].proposedRules);

    vi.spyOn(store, 'getRfcRecord').mockResolvedValueOnce(rfcB);
    vi.spyOn(store, 'listLiveProjectRfcs').mockResolvedValueOnce([rfcA, rfcB]);

    const res = await runCabWorkflowValidator({ issue: { key: 'CAB-14' } });
    expect(res.result).toBe(false);
    expect(res.errorMessage).toContain('CAB-14');
    expect(res.errorMessage).toContain('HIPAA-164.312(a)');
  });

  it('allows transition once proposed CIDR is narrowed to eliminate the compositional breach', async () => {
    const scenario = DEMO_SCENARIOS[0];
    const rfcA = makeRfc('CAB-12', scenario.rfcs[0].proposedRules);
    const narrowedRules = scenario.rfcs[1].proposedRules.map((r) =>
      r.id === 'rfc-b-app-ehr-broad' ? { ...r, sourceCidr: '10.10.20.14/32' } : r
    );
    const rfcB = makeRfc('CAB-14', narrowedRules);

    vi.spyOn(store, 'getRfcRecord').mockResolvedValueOnce(rfcB);
    vi.spyOn(store, 'listLiveProjectRfcs').mockResolvedValueOnce([rfcA, rfcB]);

    const res = await runCabWorkflowValidator({ issue: { key: 'CAB-14' } });
    expect(res.result).toBe(true);
  });

  it('blocks transition fail-closed when unresolved dynamic prefix list reference exists', async () => {
    const rfc = makeRfc(
      'CAB-20',
      [],
      [],
      [{ id: 'u1', ruleId: 'r1', token: 'pl-09f8a12b', reason: 'Dynamic prefix list', severity: 'HIGH' }]
    );
    vi.spyOn(store, 'getRfcRecord').mockResolvedValueOnce(rfc);
    vi.spyOn(store, 'listLiveProjectRfcs').mockResolvedValueOnce([rfc]);

    const res = await runCabWorkflowValidator({ issue: { key: 'CAB-20' } });
    expect(res.result).toBe(false);
    expect(res.errorMessage).toContain('pl-09f8a12b');
  });

  it('executes curated Teamwork Graph queries with compliant operation names and parses nodes', async () => {
    mockRequestTeamworkGraph.mockImplementation(async (query: string, _v: unknown, opName: string) => {
      if (opName === 'zonediff_spaceWorkItems') {
        expect(query).toContain('... on JiraWorkItem');
        expect(query).toContain('summary');
        return {
          ok: true,
          json: async () => ({
            data: {
              jiraSpaceWorkItems: {
                edges: [
                  {
                    node: {
                      id: 'ari:issue:1',
                      key: 'CAB-12',
                      summary: 'Partner DMZ Bastion',
                      status: { name: 'In Review' },
                      assignee: { name: 'Alice' },
                    },
                  },
                ],
              },
            },
          }),
        };
      }
      if (opName === 'zonediff_spaceTeams') {
        expect(query).toContain('... on AtlassianTeam');
        return {
          ok: true,
          json: async () => ({
            data: {
              atlassianTeamsBySpace: {
                edges: [{ node: { id: 'team-1', displayName: 'Integration Ops' } }],
              },
            },
          }),
        };
      }
      if (opName === 'zonediff_itemPullRequests') {
        expect(query).toContain('... on ExternalPullRequest');
        expect(query).toContain('status');
        return {
          ok: true,
          json: async () => ({
            data: {
              jiraWorkItemLinkedExternalPullRequests: {
                edges: [{ node: { id: 'pr-1', displayName: 'PR #418: Tighten SG CIDR', url: 'https://github.com/org/infra/pull/418', status: 'OPEN' } }],
              },
            },
          }),
        };
      }
      expect(query).toContain('... on ExternalDeployment');
      return {
        ok: true,
        json: async () => ({
          data: { jiraWorkItemLinkedExternalDeployments: { edges: [] } },
        }),
      };
    });

    const ctx = await fetchTeamworkGraphContext({
      cloudId: 'cloud-123',
      projectKey: 'CAB',
      projectId: '10001',
      issueId: '10100',
    });

    expect(ctx.source).toBe('TEAMWORK_GRAPH');
    expect(ctx.queriesExecuted).toEqual([
      'zonediff_spaceWorkItems',
      'zonediff_spaceTeams',
      'zonediff_itemPullRequests',
      'zonediff_itemDeployments',
    ]);
    expect(ctx.spaceWorkItems).toHaveLength(1);
    expect(ctx.spaceTeams[0].name).toBe('Integration Ops');
    expect(ctx.linkedPullRequests[0].title).toContain('PR #418');
  });

  it('detects HTTP 200 GraphQL errors from Teamwork Graph and falls back cleanly to Jira REST v3', async () => {
    mockRequestTeamworkGraph.mockResolvedValue({
      ok: true,
      json: async () => ({
        data: null,
        errors: [{ message: 'DataFetchingException: Org scope not enabled' }],
      }),
    });
    mockRequestJira.mockResolvedValue({
      ok: true,
      json: async () => ({
        issues: [
          {
            id: '101',
            key: 'CAB-12',
            fields: { summary: 'Fallback Issue', status: { name: 'Open' }, assignee: null },
          },
        ],
      }),
    });

    const ctx = await fetchTeamworkGraphContext({
      cloudId: 'cloud-123',
      projectKey: 'CAB',
      projectId: '10001',
    });

    expect(ctx.source).toBe('JIRA_REST_FALLBACK');
    expect(ctx.spaceWorkItems).toHaveLength(1);
    expect(ctx.spaceWorkItems[0].key).toBe('CAB-12');
    expect(ctx.diagnostics.some((d) => d.includes('DataFetchingException'))).toBe(true);
  });

  it('ingests compliant atlassian:document objects with issueIdOrKeys via graph:connector when connected', async () => {
    const saveSpy = vi.spyOn(store, 'saveTwgConnection').mockResolvedValue(undefined);
    vi.spyOn(store, 'getActiveTwgConnection').mockResolvedValue({
      connectionId: 'conn-twg-001',
      status: 'CONNECTED',
      lastEvent: 'CREATED',
      objectsSynced: 0,
      updatedAt: '2026-12-13T10:00:00.000Z',
    });
    mockRequestJira.mockResolvedValue({
      ok: true,
      json: async () => ({ baseUrl: 'https://example-tenant.atlassian.net' }),
    });
    mockSetObjects.mockResolvedValue({
      success: true,
      results: { accepted: [{ entityType: 'atlassian:document', entityId: { id: 'zonediff-rfc-CAB-14' } }], rejected: [] },
    });

    const scenario = DEMO_SCENARIOS[0];
    const rfc = makeRfc('CAB-14', scenario.rfcs[1].proposedRules);
    const evaluation = evaluateSegmentation({
      framework: 'HIPAA_CLINICAL',
      zones: rfc.zones,
      baselineRules: rfc.baselineRules,
      proposedRules: rfc.proposedRules,
    });

    const syncRes = await syncRfcsToTeamworkGraphConnector([
      { rfc, evaluation, concurrentRfcKeys: ['CAB-12'] },
    ]);

    expect(syncRes.connectionStatus).toBe('CONNECTED');
    expect(mockSetObjects).toHaveBeenCalledTimes(1);
    const callArg = mockSetObjects.mock.calls[0][0];
    expect(callArg.connectionId).toBe('conn-twg-001');
    expect(callArg.objects[0].associations.set[0]).toEqual({
      associationType: 'issueIdOrKeys',
      values: ['CAB-14'],
    });
    expect(callArg.objects[0]['atlassian:document'].type.category).toBe('DOCUMENT');
    expect(saveSpy).toHaveBeenCalled();

    // Also verify DELETED lifecycle disconnects cleanly
    const delRes = await handleConnectorLifecycleEvent({
      action: 'DELETED',
      connectionId: 'conn-twg-001',
    });
    expect(delRes.ok).toBe(true);
    expect(delRes.action).toBe('DELETED');
  });

  it('paginates jiraSpaceWorkItems using endCursor while hasNextPage is true', async () => {
    let pageCalls = 0;
    mockRequestTeamworkGraph.mockImplementation(async (_q: string, vars: { after?: string | null }, opName: string) => {
      if (opName === 'zonediff_spaceWorkItems') {
        pageCalls++;
        if (!vars.after) {
          return {
            ok: true,
            json: async () => ({
              data: {
                jiraSpaceWorkItems: {
                  edges: [{ node: { id: 'i1', key: 'CAB-1', title: 'Page 1 Item', status: 'Open', assignee: null } }],
                  pageInfo: { hasNextPage: true, endCursor: 'cursor-page-2' },
                },
              },
            }),
          };
        }
        return {
          ok: true,
          json: async () => ({
            data: {
              jiraSpaceWorkItems: {
                edges: [{ node: { id: 'i2', key: 'CAB-2', title: 'Page 2 Item', status: 'Open', assignee: null } }],
                pageInfo: { hasNextPage: false, endCursor: null },
              },
            },
          }),
        };
      }
      return {
        ok: true,
        json: async () => ({ data: { atlassianTeamsBySpace: { edges: [] } } }),
      };
    });

    const ctx = await fetchTeamworkGraphContext({
      cloudId: 'cloud-123',
      projectKey: 'CAB',
      projectId: '10001',
    });

    expect(pageCalls).toBe(2);
    expect(ctx.spaceWorkItems.map((i) => i.key)).toEqual(['CAB-1', 'CAB-2']);
  });

  it('deduplicates accountIds before calling /rest/api/3/user/bulk and strips approverName in insertWaiver', async () => {
    mockRequestJira.mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        values: [{ accountId: 'acct-1', displayName: 'CAB Reviewer' }],
      }),
    });
    const names = await jira.resolveUserDisplayNames(['acct-1', 'acct-1', 'unknown', '']);
    expect(names.get('acct-1')).toBe('CAB Reviewer');
    expect(mockRequestJira).toHaveBeenCalledTimes(1);
    const urlCalled = String(mockRequestJira.mock.calls[0][0]);
    expect(urlCalled).toContain('accountId=acct-1');
    expect(urlCalled).not.toContain('%3D');
    expect(urlCalled).not.toContain('%26');
    expect(urlCalled.match(/accountId=/g)?.length).toBe(1);

    const bindParams = vi.fn().mockReturnValue({ execute: async () => ({ rows: [] }) });
    mockSqlPrepare.mockReturnValue({ bindParams });
    await store.insertWaiver({
      id: 'w-1',
      issueKey: 'CAB-14',
      findingId: 'f-1',
      approverAccountId: 'acct-1',
      approverName: 'Personal Name Should Not Persist',
      rationale: 'Temporary approved exception',
      expiresAt: '2026-12-20T00:00:00.000Z',
      createdAt: '2026-12-13T10:00:00.000Z',
      proofDigestAtWaiver: 'abc123',
    });
    // 5th bound param (approver_name column) must be empty string so no personal name is stored
    expect(bindParams.mock.calls[0][4]).toBe('');
  });

  it('deduplicates concurrent ensureSchema DDL calls and retries transient UND_ERR_SOCKET SQL failures', async () => {
    store.resetSchemaStateForTest();
    mockSqlExecuteDDL.mockResolvedValue({ rows: [] });

    await Promise.all([store.ensureSchema(), store.ensureSchema(), store.ensureSchema()]);
    expect(mockSqlExecuteDDL).toHaveBeenCalledTimes(3);

    const socketErr = Object.assign(new TypeError('fetch failed'), {
      cause: Object.assign(new Error('other side closed'), { code: 'UND_ERR_SOCKET' }),
    });

    let rfcQueryAttempts = 0;
    mockSqlPrepare.mockImplementation((query: string) => {
      if (query.includes('FROM zd_rfcs WHERE project_key = ?')) {
        return {
          bindParams: () => ({
            execute: async () => {
              rfcQueryAttempts++;
              if (rfcQueryAttempts === 1) throw socketErr;
              return {
                rows: [
                  {
                    issue_key: 'CAB-21',
                    project_key: 'CAB',
                    title: 'RFC CAB-21',
                    owner_team: 'Clinical Data Platform',
                    framework: 'HIPAA_CLINICAL',
                    source_format: 'zonediff_json',
                    source_label: 'sample.json',
                    payload_json: JSON.stringify({
                      zones: HOSPITAL_HIPAA_ZONES,
                      baselineRules: HOSPITAL_BASELINE_RULES,
                      proposedRules: [],
                      unknownReferences: [],
                    }),
                    last_verdict: 'VERIFIED_SAFE',
                    last_proof_digest: 'digest123',
                    twg_synced_at: null,
                    twg_object_id: null,
                    updated_at: '2026-12-13T10:00:00.000Z',
                  },
                ],
              };
            },
          }),
        };
      }
      return {
        bindParams: () => ({ execute: async () => ({ rows: [] }) }),
        execute: async () => ({ rows: [] }),
      };
    });

    const rfcs = await store.listProjectRfcs('CAB');
    expect(rfcQueryAttempts).toBe(2);
    expect(rfcs).toHaveLength(1);
    expect(rfcs[0].issueKey).toBe('CAB-21');
  });

  describe('pruning RFCs whose Jira issue was deleted', () => {
    const rowFor = (issueKey: string) => ({
      issue_key: issueKey,
      project_key: 'CAB',
      title: `RFC ${issueKey}`,
      owner_team: 'Clinical Data Platform',
      framework: 'HIPAA_CLINICAL',
      source_format: 'zonediff_json',
      source_label: 'sample.json',
      payload_json: JSON.stringify({
        zones: HOSPITAL_HIPAA_ZONES,
        baselineRules: HOSPITAL_BASELINE_RULES,
        proposedRules: [],
        unknownReferences: [],
      }),
      last_verdict: 'BLOCKED',
      last_proof_digest: 'digest',
      twg_synced_at: null,
      twg_object_id: null,
      updated_at: '2026-12-13T10:00:00.000Z',
    });

    function mockSqlWithRows(deletes: Array<{ query: string; key: unknown }>) {
      mockSqlExecuteDDL.mockResolvedValue({ rows: [] });
      mockSqlPrepare.mockImplementation((query: string) => ({
        bindParams: (...params: unknown[]) => ({
          execute: async () => {
            if (query.startsWith('DELETE')) deletes.push({ query, key: params[0] });
            if (query.includes('FROM zd_rfcs WHERE project_key')) {
              return { rows: [rowFor('CAB-30'), rowFor('CAB-31')] };
            }
            return { rows: [] };
          },
        }),
        execute: async () => ({ rows: [] }),
      }));
    }

    it('drops and purges RFCs that bulkfetch no longer returns', async () => {
      const deletes: Array<{ query: string; key: unknown }> = [];
      mockSqlWithRows(deletes);
      mockRequestJira.mockImplementation(async (path: string, init: { body: string }) => {
        expect(path).toBe('/rest/api/3/issue/bulkfetch');
        expect(JSON.parse(init.body).issueIdsOrKeys).toEqual(['CAB-30', 'CAB-31']);
        return { ok: true, json: async () => ({ issues: [{ key: 'CAB-30' }] }) };
      });

      const rfcs = await store.listLiveProjectRfcs('CAB');

      expect(rfcs.map((r) => r.issueKey)).toEqual(['CAB-30']);
      expect(deletes.map((d) => d.key)).toEqual(['CAB-31', 'CAB-31']);
      expect(deletes.some((d) => d.query.includes('zd_rfcs'))).toBe(true);
      expect(deletes.some((d) => d.query.includes('zd_waivers'))).toBe(true);
      expect(mockKvsDelete).toHaveBeenCalledWith('gate:CAB-31');
    });

    it('keeps every RFC when the existence check fails', async () => {
      const deletes: Array<{ query: string; key: unknown }> = [];
      mockSqlWithRows(deletes);
      mockRequestJira.mockResolvedValue({ ok: false, status: 503, json: async () => ({}) });

      const rfcs = await store.listLiveProjectRfcs('CAB');

      expect(rfcs.map((r) => r.issueKey)).toEqual(['CAB-30', 'CAB-31']);
      expect(deletes).toHaveLength(0);
      expect(mockKvsDelete).not.toHaveBeenCalled();
    });
  });

  it('retries Teamwork Graph setObjects on transient failure with strictly monotonic updateSequenceNumber', async () => {
    vi.spyOn(store, 'saveTwgConnection').mockResolvedValue(undefined);
    vi.spyOn(store, 'getActiveTwgConnection').mockResolvedValue({
      connectionId: 'conn-twg-retry',
      status: 'CONNECTED',
      lastEvent: 'CREATED',
      objectsSynced: 0,
      updatedAt: '2026-12-13T10:00:00.000Z',
    });
    mockRequestJira.mockResolvedValue({
      ok: true,
      json: async () => ({ baseUrl: 'https://example-tenant.atlassian.net' }),
    });

    const socketErr = Object.assign(new TypeError('fetch failed'), {
      cause: Object.assign(new Error('other side closed'), { code: 'UND_ERR_SOCKET' }),
    });
    mockSetObjects
      .mockRejectedValueOnce(socketErr)
      .mockResolvedValueOnce({
        success: true,
        results: { accepted: [{ entityType: 'atlassian:document', entityId: { id: 'zonediff-rfc-CAB-14' } }], rejected: [] },
      });

    const scenario = DEMO_SCENARIOS[0];
    const rfc = makeRfc('CAB-14', scenario.rfcs[1].proposedRules);
    const evaluation = evaluateSegmentation({
      framework: 'HIPAA_CLINICAL',
      zones: rfc.zones,
      baselineRules: rfc.baselineRules,
      proposedRules: rfc.proposedRules,
    });

    const syncRes = await syncRfcsToTeamworkGraphConnector([{ rfc, evaluation, concurrentRfcKeys: [] }]);
    expect(syncRes.ok).toBe(true);
    expect(mockSetObjects).toHaveBeenCalledTimes(2);
    const seq1 = mockSetObjects.mock.calls[0][0].objects[0].updateSequenceNumber;
    const seq2 = mockSetObjects.mock.calls[1][0].objects[0].updateSequenceNumber;
    expect(seq2).toBeGreaterThan(seq1);

    // Exhausting retries returns ok: false so UI surfaces retry warning instead of false success
    mockSetObjects.mockRejectedValue(socketErr);
    const failedRes = await syncRfcsToTeamworkGraphConnector([{ rfc, evaluation, concurrentRfcKeys: [] }]);
    expect(failedRes.ok).toBe(false);
    expect(failedRes.message).toContain('Teamwork Graph ingestion failed');
  });

  it('fails closed in workflow validator when Forge SQL is unreachable, even with no cache or cached VERIFIED_SAFE', async () => {
    const sqlDown = new Error('Forge SQL unreachable');

    // Case 1: SQL fails and KVS has no entry
    vi.spyOn(store, 'getRfcRecord').mockRejectedValueOnce(sqlDown);
    vi.spyOn(store, 'getGateCacheEntry').mockResolvedValueOnce(null);
    const resNoCache = await runCabWorkflowValidator({ issue: { key: 'CAB-14' } });
    expect(resNoCache.result).toBe(false);
    expect(resNoCache.errorMessage).toContain('Forge SQL is temporarily unreachable');

    // Case 2: SQL fails and KVS holds a potentially stale VERIFIED_SAFE entry
    vi.spyOn(store, 'getRfcRecord').mockRejectedValueOnce(sqlDown);
    vi.spyOn(store, 'getGateCacheEntry').mockResolvedValueOnce({
      issueKey: 'CAB-14',
      projectKey: 'CAB',
      verdict: 'VERIFIED_SAFE',
      findingCount: 0,
      unknownCount: 0,
      topReason: '',
      proofDigest: 'abc',
      updatedAt: '2026-12-13T10:00:00.000Z',
    });
    const resStaleSafe = await runCabWorkflowValidator({ issue: { key: 'CAB-14' } });
    expect(resStaleSafe.result).toBe(false);
    expect(resStaleSafe.errorMessage).toContain('re-verify');
  });

  it('does not mark an RFC Indexed when zone documents succeed but the RFC proof object is rejected', async () => {
    vi.spyOn(store, 'saveTwgConnection').mockResolvedValue(undefined);
    vi.spyOn(store, 'getActiveTwgConnection').mockResolvedValue({
      connectionId: 'conn-twg-partial',
      status: 'CONNECTED',
      lastEvent: 'CREATED',
      objectsSynced: 0,
      updatedAt: '2026-12-13T10:00:00.000Z',
    });
    mockRequestJira.mockResolvedValue({
      ok: true,
      json: async () => ({ baseUrl: 'https://example-tenant.atlassian.net' }),
    });
    mockSetObjects.mockResolvedValueOnce({
      success: true,
      results: {
        accepted: [
          { entityType: 'atlassian:document', entityId: { id: 'zonediff-zone-CAB-partner-dmz' } },
          { entityType: 'atlassian:document', entityId: { id: 'zonediff-zone-CAB-bastion-jump' } },
        ],
        rejected: [
          { entityType: 'atlassian:document', entityId: { id: 'zonediff-rfc-CAB-14' }, error: 'Schema check' },
        ],
      },
    });

    const scenario = DEMO_SCENARIOS[0];
    const rfc = makeRfc('CAB-14', scenario.rfcs[1].proposedRules);
    rfc.twgSyncedAt = '2026-12-13T09:00:00.000Z';
    const evaluation = evaluateSegmentation({
      framework: 'HIPAA_CLINICAL',
      zones: rfc.zones,
      baselineRules: rfc.baselineRules,
      proposedRules: rfc.proposedRules,
    });

    const upsertSpy = vi.spyOn(store, 'upsertRfcRecord').mockResolvedValue(undefined);
    const payloads = [{ rfc, evaluation, concurrentRfcKeys: [] }];
    const syncRes = await syncRfcsToTeamworkGraphConnector(payloads);
    expect(syncRes.ok).toBe(false);
    expect(syncRes.rejectedObjectIds).toContain('zonediff-rfc-CAB-14');

    await applyTwgSyncTimestamps(payloads, syncRes);
    expect(rfc.twgSyncedAt).toBeUndefined();
    expect(rfc.twgObjectId).toBeUndefined();
    expect(upsertSpy).toHaveBeenCalled();
  });

  it('reports per-dataset provenance accurately when teams come from Teamwork Graph but work items fall back to Jira REST', async () => {
    mockRequestTeamworkGraph.mockImplementation(async (_q: string, _v: unknown, opName: string) => {
      if (opName === 'zonediff_spaceWorkItems') {
        return {
          ok: true,
          json: async () => ({ data: null, errors: [{ message: 'Work items unavailable' }] }),
        };
      }
      if (opName === 'zonediff_spaceTeams') {
        return {
          ok: true,
          json: async () => ({
            data: {
              atlassianTeamsBySpace: {
                edges: [{ node: { id: 'team-1', displayName: 'Clinical SecOps' } }],
              },
            },
          }),
        };
      }
      return { ok: true, json: async () => ({ data: null, errors: [{ message: 'Unavailable' }] }) };
    });
    mockRequestJira.mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        issues: [{ id: '1', key: 'CAB-14', fields: { summary: 'REST Fallback RFC', status: { name: 'Open' }, assignee: null } }],
      }),
    });

    const ctx = await fetchTeamworkGraphContext({
      cloudId: 'cloud-123',
      projectKey: 'CAB',
      projectId: '10001',
    });

    expect(ctx.source).toBe('TEAMWORK_GRAPH');
    expect(ctx.teamsSource).toBe('TEAMWORK_GRAPH');
    expect(ctx.workItemsSource).toBe('JIRA_REST_FALLBACK');
    expect(ctx.spaceWorkItems[0].key).toBe('CAB-14');
    expect(ctx.spaceTeams[0].name).toBe('Clinical SecOps');
  });

  it('replaces prior duplicate proof attachment and updates existing ZoneDiff proof comment in place', async () => {
    mockRequestJira.mockImplementation(async (url: string, init?: { method?: string }) => {
      const method = init?.method ?? 'GET';
      if (url.includes('?fields=attachment')) {
        return {
          ok: true,
          json: async () => ({
            fields: {
              attachment: [
                { id: 'att-old-1', filename: 'zonediff-proof-CAB-14.md' },
                { id: 'att-other', filename: 'firewall.json' },
              ],
            },
          }),
        };
      }
      if (method === 'DELETE' && url.includes('/attachment/att-old-1')) {
        return { ok: true, status: 204 };
      }
      if (method === 'POST' && url.includes('/attachments')) {
        return { ok: true, json: async () => [{ id: 'att-new-2', filename: 'zonediff-proof-CAB-14.md' }] };
      }
      if (method === 'GET' && url.includes('/comment?')) {
        return {
          ok: true,
          json: async () => ({
            comments: [{ id: 'cmt-10', body: { content: [{ content: [{ text: 'ZoneDiff CAB Segmentation Proof attached (BLOCKED).' }] }] } }],
          }),
        };
      }
      if (method === 'PUT' && url.includes('/comment/cmt-10')) {
        return { ok: true, json: async () => ({ id: 'cmt-10' }) };
      }
      return { ok: true, json: async () => ({}) };
    });

    const res = await jira.attachMarkdownProofToIssue(
      'CAB-14',
      'zonediff-proof-CAB-14.md',
      '# Proof',
      'ZoneDiff CAB Segmentation Proof attached (VERIFIED_SAFE).'
    );

    expect(res.attachmentId).toBe('att-new-2');
    expect(res.replacedCount).toBe(1);
    const deleteCalls = mockRequestJira.mock.calls.filter((c) => c[1]?.method === 'DELETE');
    expect(deleteCalls).toHaveLength(1);
    const putCommentCalls = mockRequestJira.mock.calls.filter(
      (c) => c[1]?.method === 'PUT' && String(c[0]).includes('/comment/cmt-10')
    );
    expect(putCommentCalls).toHaveLength(1);
  });

  it('uses truthful concurrent RFC provenance wording and EXPIRED waiver status in Markdown proof reports', () => {
    const scenario = DEMO_SCENARIOS[0];
    const rfc = makeRfc('CAB-14', scenario.rfcs[1].proposedRules);
    const evaluation = evaluateSegmentation({
      framework: 'HIPAA_CLINICAL',
      zones: rfc.zones,
      baselineRules: rfc.baselineRules,
      proposedRules: rfc.proposedRules,
    });

    const fallbackMd = buildCabProofMarkdown({
      issueKey: rfc.issueKey,
      issueTitle: rfc.title,
      ownerTeam: rfc.ownerTeam,
      sourceLabel: rfc.sourceLabel,
      zones: rfc.zones,
      proposedRules: rfc.proposedRules,
      concurrentRfcKeys: ['CAB-12'],
      concurrentSource: 'JIRA_REST_FALLBACK',
      evaluation,
      waivers: [
        {
          id: 'w-exp',
          issueKey: 'CAB-14',
          findingId: 'f-1',
          approverAccountId: 'acct-1',
          approverName: 'CAB Reviewer',
          rationale: 'Temporary approved exception',
          expiresAt: '2020-01-01T00:00:00.000Z',
          createdAt: '2019-12-01T00:00:00.000Z',
          proofDigestAtWaiver: evaluation.proofDigestSha256,
        },
      ],
    });
    expect(fallbackMd).toContain('concurrent project RFCs');
    expect(fallbackMd).not.toContain('concurrent Teamwork Graph RFCs');
    expect(fallbackMd).toContain('[EXPIRED]');

    const liveTwgMd = buildCabProofMarkdown({
      issueKey: rfc.issueKey,
      issueTitle: rfc.title,
      ownerTeam: rfc.ownerTeam,
      sourceLabel: rfc.sourceLabel,
      zones: rfc.zones,
      proposedRules: rfc.proposedRules,
      concurrentRfcKeys: ['CAB-12'],
      concurrentSource: 'TEAMWORK_GRAPH',
      evaluation,
      waivers: [],
    });
    expect(liveTwgMd).toContain('concurrent Teamwork Graph RFCs');
  });
});
