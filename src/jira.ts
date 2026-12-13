import api, { route } from '@forge/api';

export interface JiraAttachmentSummary {
  id: string;
  filename: string;
  mimeType: string;
  size: number;
  created: string;
}

export interface JiraRemoteLinkSummary {
  id: number;
  title: string;
  url: string;
  isConfluence: boolean;
}

export interface JiraIssueMeta {
  id: string;
  key: string;
  summary: string;
  statusName: string;
  projectKey: string;
  projectId: string;
  assigneeName: string;
  attachments: JiraAttachmentSummary[];
  remoteLinks: JiraRemoteLinkSummary[];
}

export interface JiraCurrentUser {
  accountId: string;
  displayName: string;
}

let cachedSiteOrigin: string | null = null;

export async function getSiteOrigin(): Promise<string> {
  if (cachedSiteOrigin) return cachedSiteOrigin;
  try {
    const res = await api.asUser().requestJira(route`/rest/api/3/serverInfo`, {
      headers: { Accept: 'application/json' },
    });
    if (res.ok) {
      const data = (await res.json()) as { baseUrl?: string };
      if (data.baseUrl) {
        cachedSiteOrigin = data.baseUrl.replace(/\/+$/, '');
        return cachedSiteOrigin;
      }
    }
  } catch (err) {
    console.warn('getSiteOrigin failed:', err);
  }
  return 'https://atlassian.net';
}

export async function getCurrentUser(): Promise<JiraCurrentUser> {
  const res = await api.asUser().requestJira(route`/rest/api/3/myself`, {
    headers: { Accept: 'application/json' },
  });
  if (!res.ok) {
    return { accountId: 'unknown', displayName: 'Jira Reviewer' };
  }
  const data = (await res.json()) as { accountId?: string; displayName?: string };
  return {
    accountId: data.accountId ?? 'unknown',
    displayName: data.displayName ?? 'Jira Reviewer',
  };
}

export async function resolveUserDisplayNames(accountIds: string[]): Promise<Map<string, string>> {
  const uniqueIds = Array.from(new Set(accountIds.filter((id) => Boolean(id) && id !== 'unknown')));
  const map = new Map<string, string>();
  if (uniqueIds.length === 0) return map;

  // Deduplicated accountIds required by /rest/api/3/user/bulk.
  // Use URLSearchParams so Forge's route tag does not percent-encode '=' and '&'.
  for (let i = 0; i < uniqueIds.length; i += 50) {
    const chunk = uniqueIds.slice(i, i + 50);
    const params = new URLSearchParams();
    for (const id of chunk) {
      params.append('accountId', id);
    }
    try {
      const res = await api.asUser().requestJira(route`/rest/api/3/user/bulk?${params}`, {
        headers: { Accept: 'application/json' },
      });
      if (res.ok) {
        const data = (await res.json()) as {
          values?: Array<{ accountId?: string; displayName?: string }>;
        };
        for (const u of data.values ?? []) {
          if (u.accountId && u.displayName) {
            map.set(u.accountId, u.displayName);
          }
        }
      } else {
        console.warn(`resolveUserDisplayNames HTTP ${res.status} for ${chunk.length} account(s)`);
      }
    } catch (err) {
      console.warn('resolveUserDisplayNames failed:', err);
    }
  }
  return map;
}

export async function getIssueMeta(issueKey: string): Promise<JiraIssueMeta> {
  const res = await api
    .asUser()
    .requestJira(
      route`/rest/api/3/issue/${issueKey}?fields=summary,status,project,assignee,attachment`,
      { headers: { Accept: 'application/json' } }
    );
  if (!res.ok) {
    throw new Error(`Failed to fetch Jira issue ${issueKey} (HTTP ${res.status})`);
  }
  const data = (await res.json()) as {
    id: string;
    key: string;
    fields: {
      summary?: string;
      status?: { name?: string };
      project?: { id?: string; key?: string };
      assignee?: { displayName?: string } | null;
      attachment?: Array<{
        id: string;
        filename: string;
        mimeType?: string;
        size?: number;
        created?: string;
      }>;
    };
  };

  let remoteLinks: JiraRemoteLinkSummary[] = [];
  try {
    const rlRes = await api
      .asUser()
      .requestJira(route`/rest/api/3/issue/${issueKey}/remotelink`, {
        headers: { Accept: 'application/json' },
      });
    if (rlRes.ok) {
      const rlData = (await rlRes.json()) as Array<{
        id: number;
        object?: { title?: string; url?: string };
      }>;
      remoteLinks = rlData
        .filter((x) => Boolean(x.object?.url))
        .map((x) => {
          const url = x.object?.url ?? '';
          return {
            id: x.id,
            title: x.object?.title ?? url,
            url,
            isConfluence: /\/wiki\//i.test(url),
          };
        });
    }
  } catch {
    // Non-fatal
  }

  const attachments: JiraAttachmentSummary[] = (data.fields.attachment ?? [])
    .filter((a) => /\.(json|csv|txt|tfplan)$/i.test(a.filename))
    .map((a) => ({
      id: a.id,
      filename: a.filename,
      mimeType: a.mimeType ?? 'text/plain',
      size: a.size ?? 0,
      created: a.created ?? '',
    }));

  return {
    id: data.id,
    key: data.key,
    summary: data.fields.summary ?? issueKey,
    statusName: data.fields.status?.name ?? 'Open',
    projectKey: data.fields.project?.key ?? issueKey.split('-')[0],
    projectId: data.fields.project?.id ?? '',
    assigneeName: data.fields.assignee?.displayName ?? 'Unassigned',
    attachments,
    remoteLinks,
  };
}

export async function fetchAttachmentText(attachmentId: string): Promise<string> {
  const res = await api
    .asUser()
    .requestJira(route`/rest/api/3/attachment/content/${attachmentId}`);
  if (!res.ok) {
    throw new Error(`Could not download attachment ${attachmentId} (HTTP ${res.status})`);
  }
  return await res.text();
}

export async function getProjectMeta(projectKey: string): Promise<{ id: string; key: string; name: string }> {
  const res = await api.asUser().requestJira(route`/rest/api/3/project/${projectKey}`, {
    headers: { Accept: 'application/json' },
  });
  if (!res.ok) {
    throw new Error(`Could not load project ${projectKey} (HTTP ${res.status})`);
  }
  const data = (await res.json()) as { id: string; key: string; name: string };
  return data;
}

async function resolveCreatableIssueTypeId(
  projectKey: string,
  preferSubtask: boolean
): Promise<{ id: string; isSubtask: boolean }> {
  const res = await api
    .asUser()
    .requestJira(route`/rest/api/3/project/${projectKey}`, {
      headers: { Accept: 'application/json' },
    });
  if (!res.ok) {
    throw new Error(`Could not inspect issue types for project ${projectKey}`);
  }
  const proj = (await res.json()) as {
    issueTypes?: Array<{ id: string; name: string; subtask?: boolean }>;
  };
  const types = proj.issueTypes ?? [];
  if (preferSubtask) {
    const sub = types.find((t) => t.subtask === true);
    if (sub) return { id: sub.id, isSubtask: true };
  }
  const standard =
    types.find((t) => !t.subtask && /^task$/i.test(t.name)) ??
    types.find((t) => !t.subtask && !/epic/i.test(t.name)) ??
    types[0];
  if (!standard) {
    throw new Error(`No creatable issue types found in project ${projectKey}`);
  }
  return { id: standard.id, isSubtask: Boolean(standard.subtask) };
}

function adfParagraph(text: string) {
  return {
    type: 'doc',
    version: 1,
    content: text.split('\n').map((line) => ({
      type: 'paragraph',
      content: line ? [{ type: 'text', text: line }] : [],
    })),
  };
}

export async function createJiraIssue(params: {
  projectKey: string;
  summary: string;
  description: string;
  parentKey?: string;
  labels?: string[];
}): Promise<{ id: string; key: string }> {
  const issueType = await resolveCreatableIssueTypeId(params.projectKey, Boolean(params.parentKey));
  const fields: Record<string, unknown> = {
    project: { key: params.projectKey },
    issuetype: { id: issueType.id },
    summary: params.summary.slice(0, 240),
    description: adfParagraph(params.description),
    labels: params.labels ?? ['zonediff-cab'],
  };
  if (params.parentKey && issueType.isSubtask) {
    fields.parent = { key: params.parentKey };
  }

  const res = await api.asUser().requestJira(route`/rest/api/3/issue`, {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ fields }),
  });

  if (!res.ok) {
    const text = await res.text();
    throw new Error(`Failed to create Jira issue in ${params.projectKey}: HTTP ${res.status} ${text.slice(0, 200)}`);
  }

  const created = (await res.json()) as { id: string; key: string };

  // If project had no subtask issue type, link back to parent issue cleanly
  if (params.parentKey && !issueType.isSubtask) {
    try {
      await api.asUser().requestJira(route`/rest/api/3/issueLink`, {
        method: 'POST',
        headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          type: { name: 'Relates' },
          inwardIssue: { key: created.key },
          outwardIssue: { key: params.parentKey },
        }),
      });
    } catch {
      // Non-fatal if link type name differs
    }
  }

  return created;
}

export async function attachMarkdownProofToIssue(
  issueKey: string,
  filename: string,
  markdown: string,
  commentSummary: string
): Promise<{ attachmentId: string; filename: string; replacedCount?: number }> {
  // Replace any prior ZoneDiff proof attachment with the exact same filename to avoid duplicate clutter
  let replacedCount = 0;
  try {
    const existingRes = await api
      .asUser()
      .requestJira(route`/rest/api/3/issue/${issueKey}?fields=attachment`, {
        headers: { Accept: 'application/json' },
      });
    if (existingRes.ok) {
      const issueData = (await existingRes.json()) as {
        fields?: { attachment?: Array<{ id: string; filename: string }> };
      };
      const priorProofs = (issueData.fields?.attachment ?? []).filter((a) => a.filename === filename);
      for (const prior of priorProofs) {
        const delRes = await api.asUser().requestJira(route`/rest/api/3/attachment/${prior.id}`, {
          method: 'DELETE',
        });
        if (delRes.ok) {
          replacedCount++;
        } else {
          console.warn(`Could not remove prior proof attachment ${prior.id}: HTTP ${delRes.status}`);
        }
      }
    }
  } catch (err) {
    console.warn(`Pre-upload proof deduplication failed for ${issueKey}:`, err);
  }

  const boundary = `----ZoneDiffBoundary${Date.now()}`;
  const body =
    `--${boundary}\r\n` +
    `Content-Disposition: form-data; name="file"; filename="${filename}"\r\n` +
    `Content-Type: text/markdown; charset=utf-8\r\n\r\n` +
    `${markdown}\r\n` +
    `--${boundary}--\r\n`;

  const res = await api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}/attachments`, {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'X-Atlassian-Token': 'no-check',
      'Content-Type': `multipart/form-data; boundary=${boundary}`,
    },
    body,
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Failed to attach proof to ${issueKey}: HTTP ${res.status} ${errText.slice(0, 200)}`);
  }

  const uploaded = (await res.json()) as Array<{ id: string; filename: string }>;
  const first = uploaded[0];

  // Update existing ZoneDiff proof comment in place if present, otherwise post a new comment
  try {
    let existingCommentId: string | null = null;
    const commentsRes = await api
      .asUser()
      .requestJira(route`/rest/api/3/issue/${issueKey}/comment?orderBy=-created&maxResults=25`, {
        headers: { Accept: 'application/json' },
      });
    if (commentsRes.ok) {
      const commentsData = (await commentsRes.json()) as {
        comments?: Array<{ id: string; body?: unknown }>;
      };
      const match = (commentsData.comments ?? []).find((c) =>
        JSON.stringify(c.body ?? '').includes('ZoneDiff CAB Segmentation Proof attached')
      );
      if (match) existingCommentId = match.id;
    }

    if (existingCommentId) {
      const putRes = await api
        .asUser()
        .requestJira(route`/rest/api/3/issue/${issueKey}/comment/${existingCommentId}`, {
          method: 'PUT',
          headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
          body: JSON.stringify({ body: adfParagraph(commentSummary) }),
        });
      if (!putRes.ok) {
        console.warn(`Failed to update existing proof comment ${existingCommentId}: HTTP ${putRes.status}`);
      }
    } else {
      const postRes = await api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}/comment`, {
        method: 'POST',
        headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
        body: JSON.stringify({ body: adfParagraph(commentSummary) }),
      });
      if (!postRes.ok) {
        console.warn(`Failed to post proof comment on ${issueKey}: HTTP ${postRes.status}`);
      }
    }
  } catch (err) {
    console.warn(`Proof comment sync failed on ${issueKey}:`, err);
  }

  return {
    attachmentId: first?.id ?? 'attached',
    filename: first?.filename ?? filename,
    replacedCount,
  };
}

export async function listProjectIssuesViaRest(
  projectKey: string
): Promise<Array<{ id: string; key: string; summary: string; status: string; assignee: string }>> {
  const jql = `project = "${projectKey}" ORDER BY updated DESC`;
  const res = await api.asUser().requestJira(route`/rest/api/3/search/jql`, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      jql,
      maxResults: 25,
      fields: ['summary', 'status', 'assignee'],
    }),
  });
  if (!res.ok) return [];
  const data = (await res.json()) as {
    issues?: Array<{
      id: string;
      key: string;
      fields?: {
        summary?: string;
        status?: { name?: string };
        assignee?: { displayName?: string } | null;
      };
    }>;
  };
  return (data.issues ?? []).map((i) => ({
    id: i.id,
    key: i.key,
    summary: i.fields?.summary ?? i.key,
    status: i.fields?.status?.name ?? 'Open',
    assignee: i.fields?.assignee?.displayName ?? 'Unassigned',
  }));
}

/**
 * Returns the keys from `issueKeys` that no longer resolve to a Jira issue.
 * bulkfetch silently omits missing keys, so anything requested but not
 * returned is treated as deleted. Any request failure returns [] so callers
 * never drop records on a transient error.
 */
export async function findDeletedIssueKeys(issueKeys: string[]): Promise<string[]> {
  const missing: string[] = [];
  for (let i = 0; i < issueKeys.length; i += 100) {
    const batch = issueKeys.slice(i, i + 100);
    try {
      const res = await api.asApp().requestJira(route`/rest/api/3/issue/bulkfetch`, {
        method: 'POST',
        headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
        body: JSON.stringify({ issueIdsOrKeys: batch, fields: ['summary'] }),
      });
      if (!res.ok) return [];
      const data = (await res.json()) as { issues?: Array<{ key: string }> };
      const found = new Set((data.issues ?? []).map((issue) => issue.key));
      for (const key of batch) {
        if (!found.has(key)) missing.push(key);
      }
    } catch {
      return [];
    }
  }
  return missing;
}
