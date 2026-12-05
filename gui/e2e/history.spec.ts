import AxeBuilder from '@axe-core/playwright';
import { APIRequestContext, Page } from '@playwright/test';
import { ADMIN, adminPassword, expect, go, signIn, test } from './fixtures';

// TC-GUI-003 "CRUD documents with revisions" (angular-gui.md §5), S08 Revisions and Counters
// tabs and the S07 revision bin against a real rustegond: FR-CNT-001 (increment, decrement,
// delete, PD-320), FR-REV-002 (list, diff, revert, revision bin restore; PD-283).

const unique = () => `gui_${Date.now().toString(36)}`;

/** Creates database `db` with collection `coll`; with `revisions`, keeps up to 10 of them. */
async function collection(
  admin: APIRequestContext,
  db: string,
  coll: string,
  revisions = false,
): Promise<void> {
  expect((await admin.post('/api/v1/databases', { data: { name: db } })).ok()).toBe(true);
  expect(
    (await admin.post(`/api/v1/databases/${db}/collections`, { data: { name: coll } })).ok(),
  ).toBe(true);
  if (revisions) {
    const res = await admin.post(`/api/v1/databases/${db}/query`, {
      data: { rgql: `ALTER COLLECTION ${coll} SET REVISIONS (ENABLED, MAX 10)` },
    });
    expect(res.ok(), await res.text()).toBe(true);
  }
}

async function insert(admin: APIRequestContext, db: string, coll: string, doc: object) {
  const res = await admin.post(`/api/v1/databases/${db}/collections/${coll}/documents`, {
    data: { documents: [doc] },
  });
  expect(res.ok(), await res.text()).toBe(true);
}

async function replace(admin: APIRequestContext, db: string, coll: string, doc: { _id: string }) {
  const res = await admin.put(
    `/api/v1/databases/${db}/collections/${coll}/documents/"${doc._id}"`,
    { data: doc },
  );
  expect(res.ok(), await res.text()).toBe(true);
}

/** Signs in as admin; password hashing is slow in debug builds of rustegond, hence the wait. */
async function signedIn(page: Page): Promise<void> {
  await go(page, 'login');
  await signIn(page, ADMIN, adminPassword());
  await expect(page).toHaveURL(/dashboard$/, { timeout: 30_000 });
}

async function openDocument(page: Page, db: string, coll: string, id: string): Promise<void> {
  await signedIn(page);
  await go(page, `db/${db}/c/${coll}/doc/${encodeURIComponent(JSON.stringify(id))}`);
  await expect(page.getByRole('heading', { name: `Document ${JSON.stringify(id)}` })).toBeVisible();
}

async function noSeriousViolations(page: Page, what: string): Promise<void> {
  const result = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  const bad = result.violations.filter((v) => v.impact === 'critical' || v.impact === 'serious');
  expect(bad.map((v) => `${what}: ${v.id} ${v.nodes.map((n) => n.target.join(' '))}`)).toEqual([]);
}

test('tc_gui_003_counters_increment_decrement_delete', async ({ page, admin }) => {
  const db = unique();
  await collection(admin, db, 'products');
  await insert(admin, db, 'products', { _id: 'p1', name: 'lamp' });
  await openDocument(page, db, 'products', 'p1');

  await page.getByRole('tab', { name: 'Counters' }).click();
  await expect(page.getByRole('tab', { name: 'Counters' })).toHaveAttribute(
    'aria-selected',
    'true',
  );
  await expect(page.getByText('No counters')).toBeVisible();

  // "Add counter" is an increment of a new name.
  await page.getByLabel('Counter name').fill('views');
  await page.getByLabel('Amount').fill('3');
  await page.getByRole('button', { name: 'Add counter' }).click();
  const table = page.getByRole('table', { name: 'Counters' });
  const views = table.getByRole('row').filter({ hasText: 'views' });
  await expect(views.getByRole('cell').first()).toHaveText('3');

  await page.getByLabel('Step').fill('5');
  await page.getByRole('button', { name: 'Increment views by 5' }).click();
  await expect(views.getByRole('cell').first()).toHaveText('8');
  await page.getByRole('button', { name: 'Decrement views by 5' }).click();
  await expect(views.getByRole('cell').first()).toHaveText('3');
  const read = await admin.get(
    `/api/v1/databases/${db}/collections/products/documents/"p1"/counters?names=views`,
  );
  expect(((await read.json()) as { counters: { value: number }[] }).counters[0].value).toBe(3);
  await noSeriousViolations(page, 'S08 Counters');

  await page.getByRole('button', { name: 'Delete counter views' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Delete counter' }).click();
  await expect(page.getByText('No counters')).toBeVisible();
  const after = await admin.get(
    `/api/v1/databases/${db}/collections/products/documents/"p1"/counters`,
  );
  expect(((await after.json()) as { counters: unknown[] }).counters).toEqual([]);
});

test('tc_gui_003_revisions_list_diff_and_revert', async ({ page, admin }) => {
  const db = unique();
  await collection(admin, db, 'orders', true);
  await insert(admin, db, 'orders', { _id: 'o1', total: 1 });
  await replace(admin, db, 'orders', { _id: 'o1', total: 2 });
  await replace(admin, db, 'orders', { _id: 'o1', total: 3 });
  await openDocument(page, db, 'orders', 'o1');

  // Revisions is the default tab; two revisions (total 2, then total 1), newest first.
  const table = page.getByRole('table', { name: 'Revisions, newest first' });
  await expect(table.getByRole('row')).toHaveCount(3);
  const oldest = table.getByRole('row').nth(2);
  const rev = (await oldest.getByRole('rowheader').textContent())?.trim() ?? '';
  expect(rev).not.toBe('');

  await oldest.getByRole('button', { name: /^Compare/ }).click();
  const diff = page.getByRole('table', { name: /^Differences between revision/ });
  await expect(diff.locator('del')).toHaveText('  "total": 1');
  await expect(diff.locator('ins')).toHaveText('  "total": 3');
  await noSeriousViolations(page, 'S08 Revisions with a diff');

  await oldest.getByRole('button', { name: `Revert to revision ${rev}` }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Revert document' }).click();
  // The editor reloads the reverted document; the replaced version is a revision now.
  await expect(table.getByRole('row')).toHaveCount(4);
  const stored = await admin.get(`/api/v1/databases/${db}/collections/orders/documents/"o1"`);
  expect(((await stored.json()) as { document: { total: unknown } }).document.total).toBe(1);
  await page.getByRole('button', { name: 'Plain text editor' }).click();
  await expect(
    page.getByRole('textbox', { name: 'Document (JSON)' }).and(page.locator('textarea')),
  ).toHaveValue(/"total": 1/);
});

test('tc_gui_003_revisions_empty_state_explains_how_to_enable', async ({ page, admin }) => {
  const db = unique();
  await collection(admin, db, 'plain');
  await insert(admin, db, 'plain', { _id: 'x1' });
  await openDocument(page, db, 'plain', 'x1');
  await expect(page.getByRole('heading', { name: 'No revisions' })).toBeVisible();
  await expect(
    page.getByText('ALTER COLLECTION plain SET REVISIONS (ENABLED, MAX 10)'),
  ).toBeVisible();
});

test('tc_gui_003_revision_bin_restores_a_deleted_document', async ({ page, admin }) => {
  const db = unique();
  await collection(admin, db, 'notes', true);
  await insert(admin, db, 'notes', { _id: 'n1', text: 'keep me' });
  const del = await admin.delete(`/api/v1/databases/${db}/collections/notes/documents/"n1"`);
  expect(del.ok(), await del.text()).toBe(true);

  await signedIn(page);
  await go(page, `db/${db}/c/notes`);
  await expect(page.getByText('No documents match')).toBeVisible();

  await page.getByRole('button', { name: 'Revision bin' }).click();
  const dialog = page.getByRole('dialog', { name: 'Revision bin of notes' });
  await expect(dialog.getByRole('rowheader', { name: '"n1"' })).toBeVisible();
  await noSeriousViolations(page, 'S07 revision bin');
  await dialog.getByRole('button', { name: 'Restore document "n1"' }).click();
  await expect(dialog.getByText('The revision bin is empty')).toBeVisible();
  await dialog.getByRole('button', { name: 'Close' }).last().click();
  await expect(dialog).toHaveCount(0);

  // The documents list refreshes and shows the restored document.
  const grid = page.getByRole('grid', { name: 'Documents' });
  await expect(grid.getByRole('gridcell', { name: 'n1' })).toBeVisible();
  const stored = await admin.get(`/api/v1/databases/${db}/collections/notes/documents/"n1"`);
  expect(((await stored.json()) as { document: { text: unknown } }).document.text).toBe('keep me');
});
