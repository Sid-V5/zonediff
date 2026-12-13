import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

describe('Forge manifest invariants', () => {
  const manifest = readFileSync(resolve(process.cwd(), 'manifest.yml'), 'utf8');

  it('declares core ZoneDiff modules including graph:connector, sql, and jira:workflowValidator', () => {
    expect(manifest).toContain('jira:issuePanel:');
    expect(manifest).toContain('jira:projectPage:');
    expect(manifest).toContain('jira:workflowValidator:');
    expect(manifest).toContain('graph:connector:');
    expect(manifest).toContain('atlassian:document');
    expect(manifest).toContain('sql:');
    expect(manifest).toContain('name: nodejs24.x');
  });

  it('preserves Runs on Atlassian (zero external egress) and single-product Jira Sharing link', () => {
    expect(manifest).not.toMatch(/external:\s*\n\s*fetch:/);
    expect(manifest).not.toContain('confluence');
    expect(manifest).not.toContain('licensing:');
  });

  it('declares granular Teamwork Graph read and connector object scopes', () => {
    expect(manifest).toContain('write:object:jira');
    expect(manifest).toContain('read:object:jira');
    expect(manifest).toContain('delete:object:jira');
    expect(manifest).toContain('read:graph:issue:jira');
    expect(manifest).toContain('read:graph:issue-status:jira');
    expect(manifest).toContain('read:graph:project:jira');
    expect(manifest).toContain('read:graph:team:atlassian');
    expect(manifest).toContain('read:graph:pull-request:external');
    expect(manifest).toContain('read:graph:deployment:external');
  });
});
