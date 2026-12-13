import { mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, test } from '@playwright/test';

const SHOTS_DIR = resolve(process.cwd(), 'screenshots');
mkdirSync(SHOTS_DIR, { recursive: true });

test.describe('ZoneDiff Custom UI end-to-end and visual verification', () => {
  test('renders Cross-RFC Compositional Breach and flips to VERIFIED_SAFE on inline CIDR remediation', async ({
    page,
  }) => {
    const errors: string[] = [];
    page.on('pageerror', (err) => errors.push(err.message));

    await page.goto('/?surface=issue&issue=CAB-14');
    await expect(page.getByTestId('registered-issue-panel')).toBeVisible();
    await expect(page.getByTestId('verdict-pill')).toContainText('BLOCKED');
    await expect(page.getByTestId('compositional-banner')).toContainText('CAB-12');
    await expect(page.getByTestId('topology-canvas-panel')).toBeVisible();

    await page.screenshot({ path: resolve(SHOTS_DIR, '01-issue-breach.png'), fullPage: true });

    // Apply inline CIDR remediation (10.10.0.0/16 -> 10.10.20.14/32)
    await page.getByTestId('apply-top-fix-btn').click();
    await expect(page.getByTestId('verdict-pill')).toContainText('VERIFIED SAFE');
    await expect(page.getByTestId('verified-safe-card')).toBeVisible();
    await expect(page.getByTestId('save-patch-btn')).toBeVisible();

    await page.screenshot({ path: resolve(SHOTS_DIR, '02-issue-verified-safe.png'), fullPage: true });

    // Save patch and confirm clean persisted state
    await page.getByTestId('save-patch-btn').click();
    await expect(page.getByTestId('verdict-pill')).toContainText('VERIFIED SAFE');
    expect(errors).toEqual([]);
  });

  test('displays Teamwork Graph curated query telemetry and shadowed rule anomalies', async ({ page }) => {
    await page.goto('/?surface=issue&issue=CAB-14');
    await expect(page.getByTestId('registered-issue-panel')).toBeVisible();

    await page.getByRole('tab', { name: /Teamwork Graph/i }).click();
    await expect(page.getByTestId('twg-inspector')).toContainText('zonediff_spaceWorkItems');
    await expect(page.getByTestId('twg-inspector')).toContainText('Integration Ops');
    await expect(page.getByTestId('twg-inspector')).toContainText('PR #418');

    await page.screenshot({ path: resolve(SHOTS_DIR, '03-twg-telemetry.png'), fullPage: true });

    await page.getByRole('tab', { name: /Shadowed & Unknowns/i }).click();
    await expect(page.locator('text=SHADOWED_BY_DENY')).toBeVisible();
  });

  test('loads AWS PCI-DSS Security Group JSON from empty state and flags fail-closed Prefix List', async ({
    page,
  }) => {
    await page.goto('/?surface=issue&empty=1&issue=PCI-101');
    await expect(page.getByTestId('empty-issue-panel')).toBeVisible();

    await page.getByRole('button', { name: /Bank PCI-DSS AWS Security Groups/i }).click();
    await expect(page.getByTestId('registered-issue-panel')).toBeVisible();
    await expect(page.getByTestId('verdict-pill')).toContainText('BLOCKED');
    await expect(page.getByText('pl-09f8a12b34c567890', { exact: true })).toBeVisible();

    await page.screenshot({ path: resolve(SHOTS_DIR, '04-aws-pci-failclosed.png'), fullPage: true });
  });

  test('renders Project CAB Register with Cross-RFC collision alert and TWG connector status', async ({
    page,
  }) => {
    await page.goto('/?surface=project');
    await expect(page.getByTestId('project-register-page')).toBeVisible();
    await expect(page.getByTestId('project-collision-alert')).toContainText('CAB-12 + CAB-14');
    await expect(page.locator('text=Teamwork Graph Integration Status')).toBeVisible();

    await page.screenshot({ path: resolve(SHOTS_DIR, '05-project-register.png'), fullPage: true });
  });

  test('keeps clean layout with zero page overflow on narrow 760px Jira issue panel viewport', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 760, height: 900 });
    await page.goto('/?surface=issue&issue=CAB-14');
    await expect(page.getByTestId('registered-issue-panel')).toBeVisible();

    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth
    );
    expect(overflow).toBeLessThanOrEqual(2);
  });

  test('renders cleanly in Jira Dark Mode with dark surface tokens and SVG palette', async ({ page }) => {
    await page.goto('/?surface=issue&issue=CAB-14&theme=dark');
    await expect(page.getByTestId('registered-issue-panel')).toBeVisible();

    const mode = await page.evaluate(() => document.documentElement.getAttribute('data-color-mode'));
    const bodyBg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
    expect(mode).toBe('dark');
    expect(bodyBg).toBe('rgb(29, 33, 37)');

    await page.screenshot({ path: resolve(SHOTS_DIR, '06-dark-mode-breach.png'), fullPage: true });
  });
});
