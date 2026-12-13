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

  // Deduplicated accountIds required by /rest/api/3/user/bulk
  for (let i = 0; i < uniqueIds.length; i += 50) {
    const chunk = uniqueIds.slice(i, i + 50);
    const qs = chunk.map((id) => `accountId=${encodeURIComponent(id)}`).join('&');
    try {
      const res = await api.asUser().requestJira(route`/rest/api/3/user/bulk?${qs}`, {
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
      }
    } catch {
      // Non-fatal fallback to opaque accountId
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
): Promise<{ attachmentId: string; filename: string }> {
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

  // Post concise audit note comment
  try {
    await api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}/comment`, {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({ body: adfParagraph(commentSummary) }),
    });
  } catch {
    // Non-fatal
  }

  return {
    attachmentId: first?.id ?? 'attached',
    filename: first?.filename ?? filename,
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
