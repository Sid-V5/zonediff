import api from '@forge/api';
import { graph, types as twgTypes } from '@forge/teamwork-graph';
import { buildTeamworkGraphDocumentText, evaluateSegmentation } from '../packages/core/src/index';
import type { EvaluationResult, RfcRecord } from '../packages/core/src/types';
import { getSiteOrigin, listProjectIssuesViaRest } from './jira';
import {
  getActiveTwgConnection,
  listAllRfcs,
  saveTwgConnection,
  upsertRfcRecord,
  type TwgConnectionState,
} from './store';

export interface TwgWorkItemNode {
  id: string;
  key: string;
  title: string;
  status: string;
  assignee: string;
}

export interface TwgTeamNode {
  id: string;
  name: string;
}

export interface TwgExternalLinkNode {
  id: string;
  title: string;
  url: string;
  state: string;
}

export interface TwgOrgContext {
  source: 'TEAMWORK_GRAPH' | 'JIRA_REST_FALLBACK';
  workItemsSource: 'TEAMWORK_GRAPH' | 'JIRA_REST_FALLBACK';
  teamsSource: 'TEAMWORK_GRAPH' | 'UNAVAILABLE';
  linksSource: 'TEAMWORK_GRAPH' | 'UNAVAILABLE';
  spaceAri: string;
  workItemAri?: string;
  queriesExecuted: string[];
  spaceWorkItems: TwgWorkItemNode[];
  spaceTeams: TwgTeamNode[];
  linkedPullRequests: TwgExternalLinkNode[];
  linkedDeployments: TwgExternalLinkNode[];
  diagnostics: string[];
}

export interface TwgSyncSummary {
  ok?: boolean;
  connectionStatus: 'CONNECTED' | 'AWAITING_ADMIN_CONNECTION';
  connectionId?: string;
  lastSyncAt?: string;
  objectsSynced: number;
  acceptedCount?: number;
  rejectedCount?: number;
  acceptedObjectIds?: string[];
  rejectedObjectIds?: string[];
  message: string;
}

let lastSequenceNumber = 0;

function nextUpdateSequenceNumber(): number {
  const next = Math.max(Date.now(), lastSequenceNumber + 1);
  lastSequenceNumber = next;
  return next;
}

function isTransientTwgError(err: unknown): boolean {
  let current: unknown = err;
  for (let depth = 0; depth < 4 && current; depth++) {
    const obj = current as { message?: unknown; code?: unknown; name?: unknown; cause?: unknown };
    const text = `${String(obj.name ?? '')} ${String(obj.code ?? '')} ${String(obj.message ?? '')}`.toLowerCase();
    if (
      text.includes('fetch failed') ||
      text.includes('und_err_socket') ||
      text.includes('other side closed') ||
      text.includes('econnreset') ||
      text.includes('etimedout') ||
      text.includes('socket hang up') ||
      text.includes('429') ||
      text.includes('502') ||
      text.includes('503') ||
      text.includes('504')
    ) {
      return true;
    }
    current = obj.cause;
  }
  return false;
}

function extractCloudIdFromContext(cloudId?: string): string {
  return cloudId ?? '';
}

export function buildJiraSpaceAri(cloudId: string, projectId: string): string {
  return `ari:cloud:jira:${cloudId}:project/${projectId}`;
}

export function buildJiraWorkItemAri(cloudId: string, issueId: string): string {
  return `ari:cloud:jira:${cloudId}:issue/${issueId}`;
}

async function runCuratedQuery<T>(
  operationName: string,
  query: string,
  variables: Record<string, unknown>
): Promise<{ ok: boolean; data?: T; error?: string }> {
  try {
    const response = await api.asUser().requestTeamworkGraph(query, variables, operationName);
    if (!response.ok) {
      const msg = `${operationName}: HTTP ${response.status}`;
      console.warn('Teamwork Graph HTTP error:', msg);
      return { ok: false, error: msg };
    }
    const json = (await response.json()) as {
      data?: T;
      errors?: Array<{ message?: string }>;
    };
    if (json.errors && json.errors.length > 0) {
      const msg = `${operationName}: ${json.errors.map((e) => e.message ?? 'GraphQL error').join('; ')}`;
      console.warn('Teamwork Graph GraphQL error:', msg);
      return {
        ok: false,
        data: json.data,
        error: msg,
      };
    }
    return { ok: true, data: json.data };
  } catch (err) {
    const msg = `${operationName}: ${err instanceof Error ? err.message : String(err)}`;
    console.warn('Teamwork Graph request threw:', msg);
    return {
      ok: false,
      error: msg,
    };
  }
}

export async function fetchTeamworkGraphContext(params: {
  cloudId?: string;
  projectKey: string;
  projectId: string;
  issueId?: string;
}): Promise<TwgOrgContext> {
  const cloudId = extractCloudIdFromContext(params.cloudId);
  const spaceAri = cloudId && params.projectId ? buildJiraSpaceAri(cloudId, params.projectId) : '';
  const workItemAri = cloudId && params.issueId ? buildJiraWorkItemAri(cloudId, params.issueId) : undefined;

  const queriesExecuted: string[] = [];
  const diagnostics: string[] = [];
  let spaceWorkItems: TwgWorkItemNode[] = [];
  let spaceTeams: TwgTeamNode[] = [];
  let linkedPullRequests: TwgExternalLinkNode[] = [];
  let linkedDeployments: TwgExternalLinkNode[] = [];
  let twgSucceeded = false;
  let twgWorkItemsOk = false;
  let twgTeamsOk = false;
  let twgLinksOk = false;

  if (spaceAri) {
    queriesExecuted.push('zonediff_spaceWorkItems');
    interface SpaceWorkItemsPage {
      jiraSpaceWorkItems?: {
        edges?: Array<{
          node?: {
            id?: string;
            key?: string;
            summary?: string;
            title?: string;
            status?: { name?: string } | string | null;
            assignee?: { name?: string; displayName?: string } | null;
          };
        }>;
        pageInfo?: { hasNextPage?: boolean; endCursor?: string | null };
      };
    }
    let cursor: string | null = null;
    for (let page = 0; page < 3; page++) {
      const itemsRes: { ok: boolean; data?: SpaceWorkItemsPage; error?: string } =
        await runCuratedQuery<SpaceWorkItemsPage>(
          'zonediff_spaceWorkItems',
          `query zonediff_spaceWorkItems($spaceAri: ID!, $after: String) {
          jiraSpaceWorkItems(spaceAri: $spaceAri, first: 25, after: $after) {
            edges {
              node {
                ... on JiraWorkItem {
                  id
                  key
                  summary
                  status {
                    name
                  }
                  assignee {
                    name
                  }
                }
              }
            }
            pageInfo {
              hasNextPage
              endCursor
            }
          }
        }`,
          { spaceAri, after: cursor }
        );

      if (itemsRes.ok && itemsRes.data?.jiraSpaceWorkItems?.edges) {
        twgSucceeded = true;
        twgWorkItemsOk = true;
        const pageNodes = itemsRes.data.jiraSpaceWorkItems.edges
          .map((e) => e.node)
          .filter((n): n is NonNullable<typeof n> => Boolean(n && n.key))
          .map((n) => ({
            id: n.id ?? n.key!,
            key: n.key!,
            title: n.summary ?? n.title ?? n.key!,
            status: typeof n.status === 'string' ? n.status : (n.status?.name ?? 'Open'),
            assignee: n.assignee?.name ?? n.assignee?.displayName ?? 'Unassigned',
          }));
        spaceWorkItems.push(...pageNodes);
        const nextPageInfo = itemsRes.data.jiraSpaceWorkItems.pageInfo;
        if (nextPageInfo?.hasNextPage && nextPageInfo.endCursor) {
          cursor = nextPageInfo.endCursor;
        } else {
          break;
        }
      } else {
        if (itemsRes.error) diagnostics.push(itemsRes.error);
        break;
      }
    }

    queriesExecuted.push('zonediff_spaceTeams');
    const teamsRes = await runCuratedQuery<{
      atlassianTeamsBySpace?: {
        edges?: Array<{
          node?: {
            id?: string;
            displayName?: string;
            name?: string;
          };
        }>;
      };
    }>(
      'zonediff_spaceTeams',
      `query zonediff_spaceTeams($spaceAri: ID!) {
        atlassianTeamsBySpace(spaceAri: $spaceAri, first: 25) {
          edges {
            node {
              ... on AtlassianTeam {
                id
                displayName
              }
            }
          }
          pageInfo {
            hasNextPage
          }
        }
      }`,
      { spaceAri }
    );

    if (teamsRes.ok && teamsRes.data?.atlassianTeamsBySpace?.edges) {
      twgSucceeded = true;
      twgTeamsOk = true;
      spaceTeams = teamsRes.data.atlassianTeamsBySpace.edges
        .map((e) => e.node)
        .filter((n): n is NonNullable<typeof n> => Boolean(n))
        .map((n) => ({
          id: n.id ?? 'team',
          name: n.displayName ?? n.name ?? 'Atlassian Team',
        }));
    } else if (teamsRes.error) {
      diagnostics.push(teamsRes.error);
    }
  } else {
    diagnostics.push('Missing cloudId or projectId ARI; falling back to Jira REST v3.');
  }

  if (workItemAri) {
    queriesExecuted.push('zonediff_itemPullRequests');
    const prRes = await runCuratedQuery<{
      jiraWorkItemLinkedExternalPullRequests?: {
        edges?: Array<{
          node?: {
            id?: string;
            displayName?: string;
            title?: string;
            url?: string;
            status?: string;
            state?: string;
          };
        }>;
      };
    }>(
      'zonediff_itemPullRequests',
      `query zonediff_itemPullRequests($id: ID!) {
        jiraWorkItemLinkedExternalPullRequests(id: $id, first: 25) {
          edges {
            node {
              ... on ExternalPullRequest {
                id
                displayName
                title
                url
                status
              }
            }
          }
          pageInfo {
            hasNextPage
          }
        }
      }`,
      { id: workItemAri }
    );
    if (prRes.ok && prRes.data?.jiraWorkItemLinkedExternalPullRequests?.edges) {
      twgSucceeded = true;
      twgLinksOk = true;
      linkedPullRequests = prRes.data.jiraWorkItemLinkedExternalPullRequests.edges
        .map((e) => e.node)
        .filter((n): n is NonNullable<typeof n> => Boolean(n))
        .map((n) => ({
          id: n.id ?? 'pr',
          title: n.displayName ?? n.title ?? 'Linked Pull Request',
          url: n.url ?? '',
          state: n.status ?? n.state ?? 'OPEN',
        }));
    } else if (prRes.error) {
      diagnostics.push(prRes.error);
    }

    queriesExecuted.push('zonediff_itemDeployments');
    const depRes = await runCuratedQuery<{
      jiraWorkItemLinkedExternalDeployments?: {
        edges?: Array<{
          node?: {
            id?: string;
            displayName?: string;
            url?: string;
            state?: string;
          };
        }>;
      };
    }>(
      'zonediff_itemDeployments',
      `query zonediff_itemDeployments($id: ID!) {
        jiraWorkItemLinkedExternalDeployments(id: $id, first: 25) {
          edges {
            node {
              ... on ExternalDeployment {
                id
                displayName
                url
                state
              }
            }
          }
          pageInfo {
            hasNextPage
          }
        }
      }`,
      { id: workItemAri }
    );
    if (depRes.ok && depRes.data?.jiraWorkItemLinkedExternalDeployments?.edges) {
      twgSucceeded = true;
      twgLinksOk = true;
      linkedDeployments = depRes.data.jiraWorkItemLinkedExternalDeployments.edges
        .map((e) => e.node)
        .filter((n): n is NonNullable<typeof n> => Boolean(n))
        .map((n) => ({
          id: n.id ?? 'deploy',
          title: n.displayName ?? 'Linked Deployment',
          url: n.url ?? '',
          state: n.state ?? 'ACTIVE',
        }));
    } else if (depRes.error) {
      diagnostics.push(depRes.error);
    }
  }

  // Automatic Jira REST v3 fallback when Teamwork Graph returns empty or unavailable on a fresh site
  let usedRestFallbackForWorkItems = false;
  if (spaceWorkItems.length === 0) {
    const restItems = await listProjectIssuesViaRest(params.projectKey);
    if (restItems.length > 0 || !twgWorkItemsOk) {
      usedRestFallbackForWorkItems = true;
    }
    spaceWorkItems = restItems.map((i) => ({
      id: i.id,
      key: i.key,
      title: i.summary,
      status: i.status,
      assignee: i.assignee,
    }));
    if (!twgSucceeded) {
      diagnostics.push(
        'Using Jira REST v3 fallback for workspace items (grant Teamwork Graph org-admin scopes or wait for sandbox indexing for live graph edges).'
      );
    }
  }

  return {
    source: twgSucceeded ? 'TEAMWORK_GRAPH' : 'JIRA_REST_FALLBACK',
    workItemsSource: usedRestFallbackForWorkItems ? 'JIRA_REST_FALLBACK' : 'TEAMWORK_GRAPH',
    teamsSource: twgTeamsOk ? 'TEAMWORK_GRAPH' : 'UNAVAILABLE',
    linksSource: twgLinksOk ? 'TEAMWORK_GRAPH' : 'UNAVAILABLE',
    spaceAri,
    workItemAri,
    queriesExecuted,
    spaceWorkItems,
    spaceTeams,
    linkedPullRequests,
    linkedDeployments,
    diagnostics,
  };
}

export async function syncRfcsToTeamworkGraphConnector(
  rfcs: Array<{ rfc: RfcRecord; evaluation: EvaluationResult; concurrentRfcKeys: string[] }>
): Promise<TwgSyncSummary> {
  const conn = await getActiveTwgConnection();
  if (!conn || conn.status !== 'CONNECTED') {
    return {
      ok: false,
      connectionStatus: 'AWAITING_ADMIN_CONNECTION',
      objectsSynced: 0,
      message:
        'Enable the ZoneDiff Network Topology connector in Atlassian Administration -> Apps -> Sites -> Connected apps -> ZoneDiff -> Connections to mirror segmentation proofs into Rovo Search and Teamwork Graph.',
    };
  }

  const siteOrigin = await getSiteOrigin();
  const nowIso = new Date().toISOString();

  const buildObjects = (seq: number): twgTypes.DocumentObject[] => {
    const objects: twgTypes.DocumentObject[] = [];
    const seenZoneIds = new Set<string>();

    for (const item of rfcs) {
      const { rfc, evaluation, concurrentRfcKeys } = item;
      const docText = buildTeamworkGraphDocumentText({
        issueKey: rfc.issueKey,
        issueTitle: rfc.title,
        ownerTeam: rfc.ownerTeam,
        sourceLabel: rfc.sourceLabel,
        zones: rfc.zones,
        proposedRules: rfc.proposedRules,
        concurrentRfcKeys,
        evaluation,
        waivers: rfc.waivers,
      });

      objects.push({
        schemaVersion: '2.0',
        id: `zonediff-rfc-${rfc.issueKey}`,
        updateSequenceNumber: seq,
        displayName: `ZoneDiff Proof: ${rfc.issueKey} [${evaluation.verdict}] (${rfc.framework})`,
        description: docText.summary.slice(0, 500),
        url: `${siteOrigin}/browse/${rfc.issueKey}`,
        createdAt: rfc.updatedAt || nowIso,
        lastUpdatedAt: nowIso,
        permissions: [
          {
            accessControls: [
              {
                principals: [{ type: 'ATLASSIAN_WORKSPACE' }],
              },
            ],
          },
        ],
        associations: {
          updateSequenceNumber: seq,
          lastUpdatedAt: nowIso,
          set: [
            {
              associationType: 'issueIdOrKeys',
              values: [rfc.issueKey],
            },
          ],
        },
        'atlassian:document': {
          type: {
            category: 'DOCUMENT',
            mimeType: 'text/plain',
          },
          content: {
            mimeType: 'text/plain',
            text: docText.summary,
          },
          extractedText: docText.extractedText,
          labels: [
            'zonediff',
            'network-segmentation',
            rfc.framework.toLowerCase(),
            evaluation.verdict.toLowerCase(),
          ],
        },
      });

      for (const zone of rfc.zones) {
        const zObjId = `zonediff-zone-${rfc.projectKey}-${zone.id}`;
        if (seenZoneIds.has(zObjId)) continue;
        seenZoneIds.add(zObjId);

        const zoneSummary = `Network Security Zone ${zone.name} (${zone.tier}, ${zone.sensitivity}). CIDRs: ${zone.cidrs.join(', ') || 'none'}. Owner: ${zone.ownerTeam ?? rfc.ownerTeam}. ${zone.description}`;
        objects.push({
          schemaVersion: '2.0',
          id: zObjId,
          updateSequenceNumber: seq,
          displayName: `ZoneDiff Zone: ${zone.name} (${zone.cidrs[0] ?? zone.tier})`,
          description: zoneSummary.slice(0, 500),
          url: `${siteOrigin}/browse/${rfc.issueKey}`,
          createdAt: rfc.updatedAt || nowIso,
          lastUpdatedAt: nowIso,
          permissions: [
            {
              accessControls: [
                {
                  principals: [{ type: 'ATLASSIAN_WORKSPACE' }],
                },
              ],
            },
          ],
          associations: {
            updateSequenceNumber: seq,
            lastUpdatedAt: nowIso,
            set: [
              {
                associationType: 'issueIdOrKeys',
                values: [rfc.issueKey],
              },
            ],
          },
          'atlassian:document': {
            type: {
              category: 'DOCUMENT',
              mimeType: 'text/plain',
            },
            content: {
              mimeType: 'text/plain',
              text: zoneSummary,
            },
            extractedText: zoneSummary,
            labels: ['zonediff-zone', zone.tier.toLowerCase(), zone.sensitivity.toLowerCase()],
          },
        });
      }
    }
    return objects;
  };

  const initialObjects = buildObjects(nextUpdateSequenceNumber());
  if (initialObjects.length === 0) {
    return {
      ok: true,
      connectionStatus: 'CONNECTED',
      connectionId: conn.connectionId,
      lastSyncAt: conn.lastSyncAt,
      objectsSynced: conn.objectsSynced,
      acceptedCount: 0,
      rejectedCount: 0,
      message: 'Connected to Teamwork Graph. Seed or import an RFC to ingest topology and proof objects.',
    };
  }

  let lastErrorMsg = 'Unknown ingestion error';
  const maxAttempts = 2;

  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    const objects = attempt === 0 ? initialObjects : buildObjects(nextUpdateSequenceNumber());
    try {
      const res = await graph.setObjects({
        connectionId: conn.connectionId,
        operationType: twgTypes.OperationType.NORMAL,
        objects,
      });
      const rawAccepted = res.results?.accepted ?? [];
      const rawRejected = res.results?.rejected ?? [];
      const extractId = (entry: unknown): string | undefined => {
        const e = entry as { entityId?: { id?: string }; id?: string } | null | undefined;
        return e?.entityId?.id ?? e?.id;
      };
      const rejectedObjectIds = rawRejected
        .map(extractId)
        .filter((id): id is string => Boolean(id));
      const parsedAcceptedIds = rawAccepted
        .map(extractId)
        .filter((id): id is string => Boolean(id));
      const acceptedObjectIds =
        parsedAcceptedIds.length > 0
          ? parsedAcceptedIds
          : res.success && rawRejected.length === 0
            ? objects.map((o) => o.id)
            : [];

      const accepted = rawAccepted.length > 0 ? rawAccepted.length : res.success ? objects.length : 0;
      const rejected = rawRejected.length;

      if (!res.success || (rejected > 0 && accepted === 0)) {
        lastErrorMsg = res.error ?? `Rejected ${rejected} object(s) during Teamwork Graph ingestion`;
        if (attempt < maxAttempts - 1) {
          console.warn(`Teamwork Graph setObjects returned unsuccessful on attempt ${attempt + 1}; retrying:`, lastErrorMsg);
          await new Promise((resolve) => setTimeout(resolve, 350));
          continue;
        }
        return {
          ok: false,
          connectionStatus: 'CONNECTED',
          connectionId: conn.connectionId,
          lastSyncAt: conn.lastSyncAt,
          objectsSynced: conn.objectsSynced,
          acceptedCount: accepted,
          rejectedCount: rejected,
          acceptedObjectIds,
          rejectedObjectIds,
          message: `Teamwork Graph sync returned error: ${lastErrorMsg}`,
        };
      }

      if (rejected > 0) {
        console.warn('Teamwork Graph partial rejection:', JSON.stringify(rawRejected));
      }

      const updatedConn: TwgConnectionState = {
        ...conn,
        lastSyncAt: nowIso,
        objectsSynced: accepted,
        updatedAt: nowIso,
      };
      await saveTwgConnection(updatedConn);

      return {
        ok: rejected === 0,
        connectionStatus: 'CONNECTED',
        connectionId: conn.connectionId,
        lastSyncAt: nowIso,
        objectsSynced: accepted,
        acceptedCount: accepted,
        rejectedCount: rejected,
        acceptedObjectIds,
        rejectedObjectIds,
        message:
          rejected === 0
            ? `Synced ${accepted} ZoneDiff topology & proof document(s) to Teamwork Graph (0 rejected). Rovo Search typically reflects updated proofs within 1 to 3 minutes.`
            : `Synced ${accepted} object(s) to Teamwork Graph with ${rejected} rejected.`,
      };
    } catch (err) {
      lastErrorMsg = err instanceof Error ? err.message : String(err);
      if (attempt < maxAttempts - 1 && isTransientTwgError(err)) {
        console.warn(`Transient Teamwork Graph ingestion error (attempt ${attempt + 1}/${maxAttempts}); retrying:`, lastErrorMsg);
        await new Promise((resolve) => setTimeout(resolve, 350));
        continue;
      }
      return {
        ok: false,
        connectionStatus: 'CONNECTED',
        connectionId: conn.connectionId,
        lastSyncAt: conn.lastSyncAt,
        objectsSynced: conn.objectsSynced,
        acceptedCount: 0,
        rejectedCount: 0,
        message: `Teamwork Graph ingestion failed: ${lastErrorMsg}`,
      };
    }
  }

  return {
    ok: false,
    connectionStatus: 'CONNECTED',
    connectionId: conn.connectionId,
    lastSyncAt: conn.lastSyncAt,
    objectsSynced: conn.objectsSynced,
    acceptedCount: 0,
    rejectedCount: 0,
    acceptedObjectIds: [],
    rejectedObjectIds: [],
    message: `Teamwork Graph ingestion failed: ${lastErrorMsg}`,
  };
}

export async function applyTwgSyncTimestamps(
  syncPayloads: Array<{
    rfc: RfcRecord;
    evaluation: EvaluationResult;
    concurrentRfcKeys: string[];
  }>,
  syncRes: TwgSyncSummary
): Promise<void> {
  if (syncRes.connectionStatus !== 'CONNECTED') return;
  const acceptedIds = new Set(syncRes.acceptedObjectIds ?? []);
  const rejectedIds = new Set(syncRes.rejectedObjectIds ?? []);

  for (const item of syncPayloads) {
    const proofObjId = `zonediff-rfc-${item.rfc.issueKey}`;
    if (acceptedIds.has(proofObjId)) {
      item.rfc.twgSyncedAt = syncRes.lastSyncAt;
      item.rfc.twgObjectId = proofObjId;
      await upsertRfcRecord(item.rfc, {
        findingCount: item.evaluation.findings.length,
        unknownCount: item.evaluation.unknownReferences.length,
        topReason: item.evaluation.findings[0]?.title ?? '',
      });
    } else if (rejectedIds.has(proofObjId) || (!syncRes.ok && item.rfc.twgSyncedAt)) {
      item.rfc.twgSyncedAt = undefined;
      item.rfc.twgObjectId = undefined;
      await upsertRfcRecord(item.rfc, {
        findingCount: item.evaluation.findings.length,
        unknownCount: item.evaluation.unknownReferences.length,
        topReason: item.evaluation.findings[0]?.title ?? '',
      });
    }
  }
}

export async function handleConnectorLifecycleEvent(event: {
  action?: string;
  eventType?: string;
  connectionId?: string;
  connection?: { id?: string };
}): Promise<{ ok: boolean; connectionId?: string; action: string }> {
  const connectionId = event.connectionId ?? event.connection?.id ?? '';
  const action = String(event.action ?? event.eventType ?? 'UPDATED').toUpperCase();
  const nowIso = new Date().toISOString();
  console.log('ZoneDiff TWG lifecycle event:', JSON.stringify({ action, hasConnectionId: Boolean(connectionId) }));

  if (!connectionId) {
    console.warn('onConnectionChange received without connectionId:', JSON.stringify(event));
    return { ok: true, action };
  }

  if (action.includes('DELETE') || action.includes('DISCONNECT')) {
    await saveTwgConnection({
      connectionId,
      status: 'DISCONNECTED',
      lastEvent: action,
      objectsSynced: 0,
      updatedAt: nowIso,
    });
    return { ok: true, connectionId, action };
  }

  await saveTwgConnection({
    connectionId,
    status: 'CONNECTED',
    lastEvent: action,
    objectsSynced: 0,
    updatedAt: nowIso,
  });

  // Immediately mirror existing RFCs into Teamwork Graph on initial connection
  try {
    const allRfcs = await listAllRfcs();
    if (allRfcs.length > 0) {
      const payload = allRfcs.map((rfc) => {
        const siblings = allRfcs.filter(
          (other) => other.projectKey === rfc.projectKey && other.issueKey !== rfc.issueKey
        );
        const concurrentRules = siblings.flatMap((s) =>
          s.proposedRules.map((r) => ({ ...r, origin: 'CONCURRENT_RFC' as const, rfcIssueKey: s.issueKey }))
        );
        const evaluation = evaluateSegmentation({
          framework: rfc.framework,
          zones: rfc.zones,
          baselineRules: rfc.baselineRules,
          proposedRules: rfc.proposedRules,
          concurrentRules,
          unknownReferences: rfc.unknownReferences,
          waivers: rfc.waivers,
        });
        return {
          rfc,
          evaluation,
          concurrentRfcKeys: siblings.map((s) => s.issueKey),
        };
      });
      await syncRfcsToTeamworkGraphConnector(payload);
    }
  } catch (err) {
    console.warn('Initial Teamwork Graph backfill on connection failed:', err);
  }

  return { ok: true, connectionId, action };
}
