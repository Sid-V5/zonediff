import { kvs } from '@forge/kvs';
import sql from '@forge/sql';
import type { CabWaiver, EvaluationVerdict, RfcRecord } from '../packages/core/src/types';

export interface TwgConnectionState {
  connectionId: string;
  status: 'CONNECTED' | 'DISCONNECTED';
  lastEvent: string;
  lastSyncAt?: string;
  objectsSynced: number;
  updatedAt: string;
}

export interface GateCacheEntry {
  issueKey: string;
  projectKey: string;
  verdict: EvaluationVerdict;
  findingCount: number;
  unknownCount: number;
  topReason: string;
  proofDigest: string;
  updatedAt: string;
}

let schemaReady = false;

export async function ensureSchema(): Promise<void> {
  if (schemaReady) return;
  try {
    await sql.executeDDL(`
      CREATE TABLE IF NOT EXISTS zd_rfcs (
        issue_key VARCHAR(64) PRIMARY KEY,
        project_key VARCHAR(64) NOT NULL,
        title VARCHAR(255) NOT NULL,
        owner_team VARCHAR(128) NOT NULL,
        framework VARCHAR(32) NOT NULL,
        source_format VARCHAR(32) NOT NULL,
        source_label VARCHAR(255) NOT NULL,
        payload_json LONGTEXT NOT NULL,
        last_verdict VARCHAR(32) NOT NULL,
        last_proof_digest VARCHAR(64) NOT NULL,
        twg_synced_at VARCHAR(64),
        twg_object_id VARCHAR(128),
        updated_at VARCHAR(64) NOT NULL
      )
    `);
    await sql.executeDDL(`
      CREATE TABLE IF NOT EXISTS zd_waivers (
        waiver_id VARCHAR(64) PRIMARY KEY,
        issue_key VARCHAR(64) NOT NULL,
        finding_id VARCHAR(128) NOT NULL,
        approver_account_id VARCHAR(128) NOT NULL,
        approver_name VARCHAR(128) NOT NULL,
        rationale TEXT NOT NULL,
        expires_at VARCHAR(64) NOT NULL,
        created_at VARCHAR(64) NOT NULL,
        proof_digest_at_waiver VARCHAR(64) NOT NULL
      )
    `);
    await sql.executeDDL(`
      CREATE TABLE IF NOT EXISTS zd_twg_connections (
        connection_id VARCHAR(128) PRIMARY KEY,
        status VARCHAR(32) NOT NULL,
        last_event VARCHAR(32) NOT NULL,
        last_sync_at VARCHAR(64),
        objects_synced INT NOT NULL,
        updated_at VARCHAR(64) NOT NULL
      )
    `);
    schemaReady = true;
  } catch (err) {
    console.error('Forge SQL DDL init error (will fallback gracefully if needed):', err);
    throw err;
  }
}

interface SqlRfcRow {
  issue_key: string;
  project_key: string;
  title: string;
  owner_team: string;
  framework: RfcRecord['framework'];
  source_format: RfcRecord['sourceFormat'];
  source_label: string;
  payload_json: string;
  last_verdict: EvaluationVerdict;
  last_proof_digest: string;
  twg_synced_at: string | null;
  twg_object_id: string | null;
  updated_at: string;
}

interface SqlWaiverRow {
  waiver_id: string;
  issue_key: string;
  finding_id: string;
  approver_account_id: string;
  approver_name: string;
  rationale: string;
  expires_at: string;
  created_at: string;
  proof_digest_at_waiver: string;
}

interface SqlConnectionRow {
  connection_id: string;
  status: 'CONNECTED' | 'DISCONNECTED';
  last_event: string;
  last_sync_at: string | null;
  objects_synced: number;
  updated_at: string;
}

function rowToRfc(row: SqlRfcRow, waivers: CabWaiver[]): RfcRecord {
  const payload = JSON.parse(row.payload_json) as {
    zones: RfcRecord['zones'];
    baselineRules: RfcRecord['baselineRules'];
    proposedRules: RfcRecord['proposedRules'];
    unknownReferences: RfcRecord['unknownReferences'];
  };
  return {
    issueKey: row.issue_key,
    projectKey: row.project_key,
    title: row.title,
    ownerTeam: row.owner_team,
    framework: row.framework,
    sourceFormat: row.source_format,
    sourceLabel: row.source_label,
    zones: payload.zones ?? [],
    baselineRules: payload.baselineRules ?? [],
    proposedRules: payload.proposedRules ?? [],
    unknownReferences: payload.unknownReferences ?? [],
    waivers,
    lastVerdict: row.last_verdict,
    lastProofDigest: row.last_proof_digest,
    twgSyncedAt: row.twg_synced_at ?? undefined,
    twgObjectId: row.twg_object_id ?? undefined,
    updatedAt: row.updated_at,
  };
}

export async function listWaiversForIssue(issueKey: string): Promise<CabWaiver[]> {
  await ensureSchema();
  const res = await sql
    .prepare<SqlWaiverRow>(
      `SELECT waiver_id, issue_key, finding_id, approver_account_id, approver_name, rationale, expires_at, created_at, proof_digest_at_waiver
       FROM zd_waivers WHERE issue_key = ? ORDER BY created_at DESC`
    )
    .bindParams(issueKey)
    .execute();
  return res.rows.map((r) => ({
    id: r.waiver_id,
    issueKey: r.issue_key,
    findingId: r.finding_id,
    approverAccountId: r.approver_account_id,
    approverName: r.approver_name,
    rationale: r.rationale,
    expiresAt: r.expires_at,
    createdAt: r.created_at,
    proofDigestAtWaiver: r.proof_digest_at_waiver,
  }));
}

export async function getRfcRecord(issueKey: string): Promise<RfcRecord | null> {
  await ensureSchema();
  const res = await sql
    .prepare<SqlRfcRow>(
      `SELECT issue_key, project_key, title, owner_team, framework, source_format, source_label,
              payload_json, last_verdict, last_proof_digest, twg_synced_at, twg_object_id, updated_at
       FROM zd_rfcs WHERE issue_key = ?`
    )
    .bindParams(issueKey)
    .execute();
  if (res.rows.length === 0) return null;
  const waivers = await listWaiversForIssue(issueKey);
  return rowToRfc(res.rows[0], waivers);
}

async function listWaiversGroupedByIssue(): Promise<Map<string, CabWaiver[]>> {
  await ensureSchema();
  const res = await sql
    .prepare<SqlWaiverRow>(
      `SELECT waiver_id, issue_key, finding_id, approver_account_id, approver_name, rationale, expires_at, created_at, proof_digest_at_waiver
       FROM zd_waivers ORDER BY created_at DESC LIMIT 500`
    )
    .execute();
  const map = new Map<string, CabWaiver[]>();
  for (const r of res.rows) {
    const list = map.get(r.issue_key) ?? [];
    list.push({
      id: r.waiver_id,
      issueKey: r.issue_key,
      findingId: r.finding_id,
      approverAccountId: r.approver_account_id,
      approverName: r.approver_name,
      rationale: r.rationale,
      expiresAt: r.expires_at,
      createdAt: r.created_at,
      proofDigestAtWaiver: r.proof_digest_at_waiver,
    });
    map.set(r.issue_key, list);
  }
  return map;
}

export async function listProjectRfcs(projectKey: string): Promise<RfcRecord[]> {
  await ensureSchema();
  const [res, waiversByIssue] = await Promise.all([
    sql
      .prepare<SqlRfcRow>(
        `SELECT issue_key, project_key, title, owner_team, framework, source_format, source_label,
                payload_json, last_verdict, last_proof_digest, twg_synced_at, twg_object_id, updated_at
         FROM zd_rfcs WHERE project_key = ? ORDER BY updated_at DESC`
      )
      .bindParams(projectKey)
      .execute(),
    listWaiversGroupedByIssue(),
  ]);
  return res.rows.map((row) => rowToRfc(row, waiversByIssue.get(row.issue_key) ?? []));
}

export async function listAllRfcs(): Promise<RfcRecord[]> {
  await ensureSchema();
  const [res, waiversByIssue] = await Promise.all([
    sql
      .prepare<SqlRfcRow>(
        `SELECT issue_key, project_key, title, owner_team, framework, source_format, source_label,
                payload_json, last_verdict, last_proof_digest, twg_synced_at, twg_object_id, updated_at
         FROM zd_rfcs ORDER BY updated_at DESC LIMIT 100`
      )
      .execute(),
    listWaiversGroupedByIssue(),
  ]);
  return res.rows.map((row) => rowToRfc(row, waiversByIssue.get(row.issue_key) ?? []));
}

export async function upsertRfcRecord(
  rfc: RfcRecord,
  gateSummary?: { findingCount: number; unknownCount: number; topReason: string }
): Promise<void> {
  await ensureSchema();
  const payloadJson = JSON.stringify({
    zones: rfc.zones,
    baselineRules: rfc.baselineRules,
    proposedRules: rfc.proposedRules,
    unknownReferences: rfc.unknownReferences,
  });

  await sql
    .prepare(
      `INSERT INTO zd_rfcs (
        issue_key, project_key, title, owner_team, framework, source_format, source_label,
        payload_json, last_verdict, last_proof_digest, twg_synced_at, twg_object_id, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON DUPLICATE KEY UPDATE
        project_key = VALUES(project_key),
        title = VALUES(title),
        owner_team = VALUES(owner_team),
        framework = VALUES(framework),
        source_format = VALUES(source_format),
        source_label = VALUES(source_label),
        payload_json = VALUES(payload_json),
        last_verdict = VALUES(last_verdict),
        last_proof_digest = VALUES(last_proof_digest),
        twg_synced_at = VALUES(twg_synced_at),
        twg_object_id = VALUES(twg_object_id),
        updated_at = VALUES(updated_at)`
    )
    .bindParams(
      rfc.issueKey,
      rfc.projectKey,
      rfc.title.slice(0, 250),
      rfc.ownerTeam.slice(0, 120),
      rfc.framework,
      rfc.sourceFormat,
      rfc.sourceLabel.slice(0, 250),
      payloadJson,
      rfc.lastVerdict,
      rfc.lastProofDigest,
      rfc.twgSyncedAt ?? null,
      rfc.twgObjectId ?? null,
      rfc.updatedAt
    )
    .execute();

  // Keep lightweight KVS gate summary for ultra-fast jira:workflowValidator checks
  const cacheEntry: GateCacheEntry = {
    issueKey: rfc.issueKey,
    projectKey: rfc.projectKey,
    verdict: rfc.lastVerdict,
    findingCount: gateSummary?.findingCount ?? 0,
    unknownCount: gateSummary?.unknownCount ?? rfc.unknownReferences.length,
    topReason: gateSummary?.topReason ?? '',
    proofDigest: rfc.lastProofDigest,
    updatedAt: rfc.updatedAt,
  };
  await kvs.set(`gate:${rfc.issueKey}`, cacheEntry);
}

export async function insertWaiver(waiver: CabWaiver): Promise<void> {
  await ensureSchema();
  await sql
    .prepare(
      `INSERT INTO zd_waivers (
        waiver_id, issue_key, finding_id, approver_account_id, approver_name,
        rationale, expires_at, created_at, proof_digest_at_waiver
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON DUPLICATE KEY UPDATE
        rationale = VALUES(rationale),
        expires_at = VALUES(expires_at),
        proof_digest_at_waiver = VALUES(proof_digest_at_waiver)`
    )
    .bindParams(
      waiver.id,
      waiver.issueKey,
      waiver.findingId,
      waiver.approverAccountId,
      waiver.approverName,
      waiver.rationale,
      waiver.expiresAt,
      waiver.createdAt,
      waiver.proofDigestAtWaiver
    )
    .execute();
}

export async function getGateCacheEntry(issueKey: string): Promise<GateCacheEntry | null> {
  const entry = await kvs.get<GateCacheEntry>(`gate:${issueKey}`);
  return entry ?? null;
}

export async function saveTwgConnection(conn: TwgConnectionState): Promise<void> {
  await ensureSchema();
  await sql
    .prepare(
      `INSERT INTO zd_twg_connections (
        connection_id, status, last_event, last_sync_at, objects_synced, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?)
      ON DUPLICATE KEY UPDATE
        status = VALUES(status),
        last_event = VALUES(last_event),
        last_sync_at = VALUES(last_sync_at),
        objects_synced = VALUES(objects_synced),
        updated_at = VALUES(updated_at)`
    )
    .bindParams(
      conn.connectionId,
      conn.status,
      conn.lastEvent,
      conn.lastSyncAt ?? null,
      conn.objectsSynced,
      conn.updatedAt
    )
    .execute();
  await kvs.set('twg:active-connection', conn);
}

export async function getActiveTwgConnection(): Promise<TwgConnectionState | null> {
  try {
    await ensureSchema();
    const res = await sql
      .prepare<SqlConnectionRow>(
        `SELECT connection_id, status, last_event, last_sync_at, objects_synced, updated_at
         FROM zd_twg_connections WHERE status = 'CONNECTED' ORDER BY updated_at DESC LIMIT 1`
      )
      .execute();
    if (res.rows.length > 0) {
      const r = res.rows[0];
      return {
        connectionId: r.connection_id,
        status: r.status,
        lastEvent: r.last_event,
        lastSyncAt: r.last_sync_at ?? undefined,
        objectsSynced: r.objects_synced,
        updatedAt: r.updated_at,
      };
    }
  } catch {
    // Fall back to KVS if SQL cold init fails
  }
  const cached = await kvs.get<TwgConnectionState>('twg:active-connection');
  return cached && cached.status === 'CONNECTED' ? cached : null;
}
