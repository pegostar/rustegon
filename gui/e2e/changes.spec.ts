import { APIRequestContext } from '@playwright/test';
import { ADMIN, adminPassword, expect, go, signIn, test } from './fixtures';

// TC-GUI-009 change stream live view and subscriptions (angular-gui.md §5, S13; PD-357).

// Events arrive `closed_ts.target_duration_ms` (3 s by default) plus one poll after their commit.
const LAG = { timeout: 20_000 };

async function post(admin: APIRequestContext, path: string, data: object): Promise<void> {
  const res = await admin.post(path, { data });
  expect(res.ok(), await res.text()).toBe(true);
}

test('tc_gui_009_live_changes_pause_resume_and_subscriptions', async ({ page, admin }) => {
  const db = `e2e_changes_${Date.now()}`;
  const docs = `/api/v1/databases/${db}/collections/items/documents`;
  await post(admin, '/api/v1/databases', { name: db });
  await post(admin, `/api/v1/databases/${db}/collections`, { name: 'items' });

  await go(page, 'login');
  await signIn(page, ADMIN, adminPassword());
  await expect(page).toHaveURL(/dashboard$/);
  await page
    .getByRole('navigation', { name: 'Main' })
    .getByRole('link', { name: 'Change streams' })
    .click();
  await go(page, `changes?db=${db}&coll=items`);
  await expect(page.getByText('Changes of items')).toBeVisible();

  // Live: a filtered stream shows the matching change only.
  await page.getByLabel('Filter (optional RGQL expression)').fill('fullDocument.n >= 2');
  await page.getByLabel('Include documents').check();
  await page.getByRole('button', { name: 'Watch from now' }).click();
  await expect(page.getByRole('status').getByText('Live')).toBeVisible();
  await post(admin, docs, {
    documents: [
      { _id: 1, n: 1 },
      { _id: 2, n: 2 },
    ],
  });
  const grid = page.getByRole('grid', { name: 'Changes, newest first' });
  await expect(grid.getByRole('gridcell', { name: '{"_id":2' })).toBeVisible(LAG);
  await expect(grid.getByRole('row')).toHaveCount(2); // header + one event

  // Paused: nothing is shown; resumed: what was committed meanwhile arrives, once.
  await page.getByRole('button', { name: 'Pause' }).click();
  await expect(page.getByRole('status').getByText('Paused')).toBeVisible();
  await post(admin, docs, { documents: [{ _id: 3, n: 3 }] });
  await page.getByRole('button', { name: 'Resume' }).click();
  await expect(grid.getByRole('gridcell', { name: '{"_id":3' })).toBeVisible(LAG);
  await expect(grid.getByRole('row')).toHaveCount(3);
  await grid.getByRole('gridcell', { name: '{"_id":3' }).click();
  await expect(page.locator('rg-code-block')).toContainText('"resumeToken"');

  // A filter that is not RGQL is refused by the server with its code.
  await page.getByLabel('Filter (optional RGQL expression)').fill('op = = 1');
  await page.getByRole('button', { name: 'Watch from now' }).click();
  await expect(page.getByRole('alert')).toContainText('RGN-1010');

  // Subscriptions: create, list with its scope, delete.
  const name = `${db}_sub`;
  await page.getByRole('link', { name: 'Subscriptions' }).click();
  await expect(page).toHaveURL(/changes\/subscriptions$/);
  await page.getByRole('button', { name: 'Create subscription' }).click();
  await page.getByLabel('Name').fill(name);
  await page.getByLabel('Database').fill(db);
  await page.getByLabel('Collection').fill('items');
  await page.getByRole('button', { name: 'Create', exact: true }).click();
  const subs = page.getByRole('grid', { name: 'Subscriptions' });
  await expect(subs.getByRole('gridcell', { name: `${db}.items` })).toBeVisible();
  await subs.getByRole('gridcell', { name, exact: true }).click();
  await expect(page.locator('rg-code-block')).toContainText('"frontiers"');
  await page.getByRole('button', { name: 'Delete subscription' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByRole('textbox').fill(name);
  await dialog.getByRole('button', { name: 'Delete' }).click();
  await expect(subs.getByRole('gridcell', { name, exact: true })).toHaveCount(0);

  const res = await admin.delete(`/api/v1/databases/${db}`);
  expect(res.ok(), await res.text()).toBe(true);
});
