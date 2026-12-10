import { ApplicationRef, Type } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { render, screen, waitFor, within } from '@testing-library/angular';
import userEvent from '@testing-library/user-event';
import { ApiClient } from '../../api/api-client';
import { ApiError } from '../../api/api-error';
import { PermissionsService } from '../../core/permissions.service';
import { MONACO_LOADER } from '../../shared/json-editor';
import { CountersPanel, parseDelta, validCounterName } from './counters.panel';
import { DocumentPage } from './document.page';
import { DocumentsPage } from './documents.page';
import { lineDiff, MAX_LCS_CELLS } from './json-diff';
import { diffText, fieldText, RevisionsPanel } from './revisions.panel';

// S08 Revisions and Counters tabs and the revision bin of S07 (angular-gui.md §S08) with a
// mocked ApiClient; FR-CNT-001 (counters, PD-320), FR-REV-002 (revisions, PD-283), TC-GUI-003.

Element.prototype.scrollTo ??= () => undefined;

const never = () => new Promise<never>(() => undefined);
const settle = () => TestBed.inject(ApplicationRef).whenStable();
// Dialogs: plain DOM clicks, as in data.spec.ts (Testing Library's per-event detectChanges
// would re-enter the application tick the dialog schedules).
async function press(el: HTMLElement): Promise<void> {
  el.click();
  await settle();
}

const BASE = '/api/v1/databases/{db}/collections/{coll}';
const DOC = `${BASE}/documents/{id}`;
type Get = (path: string, opts?: { path?: Record<string, string> }) => Promise<unknown>;

interface Api {
  get: ReturnType<typeof vi.fn>;
  request: ReturnType<typeof vi.fn>;
}

function api(get: Get): Api {
  return { get: vi.fn(get), request: vi.fn().mockResolvedValue({}) };
}

async function setup<T>(
  component: Type<T>,
  a: Api,
  inputs: Record<string, unknown>,
  can: (action: string) => boolean = () => true,
) {
  return render(component, {
    providers: [
      provideRouter([]),
      { provide: ApiClient, useValue: a },
      { provide: PermissionsService, useValue: { can } },
      { provide: MONACO_LOADER, useValue: never },
    ],
    inputs: inputs as never,
  });
}

describe('line diff', () => {
  it('tc_gui_003_identical_texts_have_only_same_rows', () => {
    const rows = lineDiff('a\nb', 'a\nb');
    expect(rows.map((r) => r.kind)).toEqual(['same', 'same']);
  });

  it('tc_gui_003_a_changed_line_pairs_old_and_new', () => {
    const rows = lineDiff('{\n  "a": 1,\n  "b": 2\n}', '{\n  "a": 1,\n  "b": 3\n}');
    expect(rows.map((r) => r.kind)).toEqual(['same', 'same', 'change', 'same']);
    expect(rows[2]).toEqual({
      kind: 'change',
      left: { n: 3, text: '  "b": 2' },
      right: { n: 3, text: '  "b": 3' },
    });
  });

  it('tc_gui_003_insertions_and_deletions_keep_line_numbers', () => {
    const rows = lineDiff('a\nb\nc', 'a\nc\nd');
    expect(rows).toEqual([
      { kind: 'same', left: { n: 1, text: 'a' }, right: { n: 1, text: 'a' } },
      { kind: 'del', left: { n: 2, text: 'b' }, right: undefined },
      { kind: 'same', left: { n: 3, text: 'c' }, right: { n: 2, text: 'c' } },
      { kind: 'add', left: undefined, right: { n: 3, text: 'd' } },
    ]);
  });

  it('tc_gui_003_huge_middles_fall_back_to_a_wholesale_replacement', () => {
    const size = Math.ceil(Math.sqrt(MAX_LCS_CELLS)) + 1;
    const left = Array.from({ length: size }, (_, i) => `l${i}`).join('\n');
    const right = Array.from({ length: size }, (_, i) => `r${i}`).join('\n');
    const rows = lineDiff(`x\n${left}\ny`, `x\n${right}\ny`);
    expect(rows.length).toBe(size + 2);
    expect(rows[0].kind).toBe('same');
    expect(rows[1].kind).toBe('change');
    expect(rows.at(-1)?.kind).toBe('same');
  });
});

describe('counter and revision helpers', () => {
  it('fr_cnt_001_delta_is_a_nonzero_safe_integer', () => {
    expect(parseDelta('5')).toBe(5);
    expect(parseDelta(' -3 ')).toBe(-3);
    expect(parseDelta('+2')).toBe(2);
    expect(parseDelta('0')).toBeUndefined();
    expect(parseDelta('1.5')).toBeUndefined();
    expect(parseDelta('abc')).toBeUndefined();
    expect(parseDelta('9007199254740993')).toBeUndefined();
  });

  it('fr_cnt_001_counter_names_have_1_to_1024_bytes', () => {
    expect(validCounterName('views')).toBe(true);
    expect(validCounterName('')).toBe(false);
    expect(validCounterName('x'.repeat(1024))).toBe(true);
    expect(validCounterName('é'.repeat(513))).toBe(false);
  });

  it('fr_rev_002_field_text_and_diff_text', () => {
    expect(fieldText({ $date: '2026-01-01T00:00:00.000Z' })).toBe('2026-01-01T00:00:00.000Z');
    expect(fieldText('r1')).toBe('r1');
    expect(fieldText(undefined)).toBe('');
    expect(diffText({ _id: 'a', _rev: 'r', _updatedAt: { $date: 'x' }, n: 1 })).toBe(
      '{\n  "_id": "a",\n  "n": 1\n}',
    );
  });
});

describe('S08 Counters tab', () => {
  const inputs = { db: 'shop', coll: 'p', id: '"p1"' };
  const path = { db: 'shop', coll: 'p', id: '"p1"' };
  const listed = () =>
    Promise.resolve({
      counters: [
        { name: 'likes', value: 2 },
        { name: 'views', value: 10 },
      ],
    });

  it('fr_cnt_001_empty_state', async () => {
    await setup(
      CountersPanel,
      api(() => Promise.resolve({ counters: [] })),
      inputs,
    );
    expect(await screen.findByText('No counters')).toBeTruthy();
  });

  it('fr_cnt_001_error_shows_the_panel', async () => {
    await setup(
      CountersPanel,
      api(() => Promise.reject(new ApiError(404, 1030, 'NotFound', 'no document p1', false))),
      inputs,
    );
    expect(await screen.findByText('no document p1')).toBeTruthy();
  });

  it('fr_cnt_001_lists_and_increments_and_decrements_by_the_step', async () => {
    const a = api(listed);
    await setup(CountersPanel, a, inputs);
    const table = await screen.findByRole('table', { name: 'Counters' });
    expect(within(table).getByText('views')).toBeTruthy();
    expect(within(table).getByText('10')).toBeTruthy();
    expect(a.get).toHaveBeenCalledWith(`${DOC}/counters`, { path });
    await userEvent.click(screen.getByRole('button', { name: 'Increment views by 1' }));
    expect(a.request).toHaveBeenLastCalledWith('post', `${DOC}/counters`, {
      path,
      body: { increments: [{ name: 'views', delta: 1 }] },
    });
    // The list is read again after each write.
    await waitFor(() => expect(a.get).toHaveBeenCalledTimes(2));
    const step = await screen.findByLabelText('Step');
    await userEvent.clear(step);
    await userEvent.type(step, '5');
    await userEvent.click(screen.getByRole('button', { name: 'Decrement likes by 5' }));
    expect(a.request).toHaveBeenLastCalledWith('post', `${DOC}/counters`, {
      path,
      body: { increments: [{ name: 'likes', delta: -5 }] },
    });
  });

  it('fr_cnt_001_an_invalid_step_disables_the_buttons', async () => {
    await setup(CountersPanel, api(listed), inputs);
    const step = await screen.findByLabelText('Step');
    await userEvent.clear(step);
    await userEvent.type(step, '0');
    expect(screen.getByText('Enter a non-zero whole number.')).toBeTruthy();
    const inc = screen.getAllByRole('button', { name: /^Increment/ });
    expect(inc.every((b) => (b as HTMLButtonElement).disabled)).toBe(true);
  });

  it('fr_cnt_001_add_counter_validates_and_increments_a_new_name', async () => {
    const a = api(() => Promise.resolve({ counters: [] }));
    await setup(CountersPanel, a, inputs);
    await screen.findByText('No counters');
    await userEvent.click(screen.getByRole('button', { name: 'Add counter' }));
    expect(screen.getByText('Enter a name of 1 to 1024 bytes.')).toBeTruthy();
    expect(a.request).not.toHaveBeenCalled();
    await userEvent.type(screen.getByLabelText('Counter name'), 'stock');
    const amount = screen.getByLabelText('Amount');
    await userEvent.clear(amount);
    await userEvent.type(amount, '-4');
    await userEvent.click(screen.getByRole('button', { name: 'Add counter' }));
    expect(a.request).toHaveBeenCalledWith('post', `${DOC}/counters`, {
      path,
      body: { increments: [{ name: 'stock', delta: -4 }] },
    });
  });

  it('fr_cnt_001_deletes_after_confirmation', async () => {
    const a = api(listed);
    await setup(CountersPanel, a, inputs);
    await press(await screen.findByRole('button', { name: 'Delete counter views' }));
    const dialog = await screen.findByRole('dialog');
    await press(within(dialog).getByRole('button', { name: 'Delete counter' }));
    await waitFor(() =>
      expect(a.request).toHaveBeenCalledWith('post', `${DOC}/counters`, {
        path,
        body: { deletes: ['views'] },
      }),
    );
  });

  it('fr_cnt_001_a_failed_write_shows_the_error_panel', async () => {
    const a = api(listed);
    a.request.mockRejectedValueOnce(new ApiError(403, 4003, 'Forbidden', 'needs update', false));
    await setup(CountersPanel, a, inputs);
    await userEvent.click(await screen.findByRole('button', { name: 'Increment views by 1' }));
    expect(await screen.findByText('needs update')).toBeTruthy();
  });

  it('tc_gui_006_write_controls_are_hidden_without_update', async () => {
    await setup(CountersPanel, api(listed), inputs, (action) => action !== 'update');
    await screen.findByRole('table', { name: 'Counters' });
    expect(screen.queryByRole('button', { name: /Increment|Decrement|Delete/ })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Add counter' })).toBeNull();
  });
});

describe('S08 Revisions tab', () => {
  const current = { _id: 'a1', _rev: 'r3', total: 7 };
  const inputs = { db: 'shop', coll: 'orders', id: '"a1"', current };
  const path = { db: 'shop', coll: 'orders', id: '"a1"' };
  const revisions = [
    { _id: 'a1', _rev: 'r2', _updatedAt: { $date: '2026-01-02T00:00:00.000Z' }, total: 6 },
    { _id: 'a1', _rev: 'r1', _updatedAt: { $date: '2026-01-01T00:00:00.000Z' }, total: 5 },
  ];
  const get: Get = (p, o) =>
    Promise.resolve(
      p.endsWith('/revisions')
        ? { revisions }
        : { document: revisions.find((r) => r._rev === o?.path?.['rev']) },
    );

  it('fr_rev_002_empty_state_tells_how_to_enable_revisions', async () => {
    await setup(
      RevisionsPanel,
      api(() => Promise.resolve({ revisions: [] })),
      inputs,
    );
    expect(await screen.findByText('No revisions')).toBeTruthy();
    expect(
      screen.getByText('ALTER COLLECTION orders SET REVISIONS (ENABLED, MAX 10)'),
    ).toBeTruthy();
  });

  it('fr_rev_002_lists_newest_first_and_diffs_a_revision', async () => {
    const a = api(get);
    await setup(RevisionsPanel, a, inputs);
    const table = await screen.findByRole('table', { name: 'Revisions, newest first' });
    const rows = within(table).getAllByRole('row');
    expect(rows[1].textContent).toContain('r2');
    expect(rows[1].textContent).toContain('2026-01-02T00:00:00.000Z');
    expect(rows[2].textContent).toContain('r1');
    expect(a.get).toHaveBeenCalledWith(`${DOC}/revisions`, { path, query: { limit: 100 } });
    await userEvent.click(
      screen.getByRole('button', { name: 'Compare revision r1 with the current document' }),
    );
    expect(a.get).toHaveBeenCalledWith(`${DOC}/revisions/{rev}`, { path: { ...path, rev: 'r1' } });
    const diff = await screen.findByRole('table', {
      name: 'Differences between revision r1 (left) and the current document (right)',
    });
    expect(diff.querySelector('del')?.textContent).toBe('  "total": 5');
    expect(diff.querySelector('ins')?.textContent).toBe('  "total": 7');
    expect(screen.getByText('1 lines differ.')).toBeTruthy();
  });

  it('fr_rev_002_reverts_after_confirmation_and_notifies_the_editor', async () => {
    const a = api(get);
    const { fixture } = await setup(RevisionsPanel, a, inputs);
    const reverted = vi.fn();
    fixture.componentInstance.reverted.subscribe(reverted);
    await press(await screen.findByRole('button', { name: 'Revert to revision r2' }));
    const dialog = await screen.findByRole('dialog');
    await press(within(dialog).getByRole('button', { name: 'Revert document' }));
    await waitFor(() => expect(reverted).toHaveBeenCalled());
    expect(a.request).toHaveBeenCalledWith('post', `${DOC}/revisions/{rev}/revert`, {
      path: { ...path, rev: 'r2' },
    });
  });

  it('tc_gui_006_revert_is_hidden_without_insert', async () => {
    await setup(RevisionsPanel, api(get), inputs, (action) => action !== 'insert');
    await screen.findByRole('table', { name: 'Revisions, newest first' });
    expect(screen.queryByRole('button', { name: /^Revert/ })).toBeNull();
    expect(screen.getAllByRole('button', { name: /^Compare/ }).length).toBe(2);
  });
});

describe('S08 tabs in the document editor', () => {
  const stored = { _id: 'a1', _rev: 'r1', total: 5 };
  const get: Get = (p) =>
    Promise.resolve(
      p.endsWith('/counters')
        ? { counters: [{ name: 'views', value: 3 }] }
        : p.endsWith('/revisions')
          ? { revisions: [] }
          : { document: stored },
    );

  it('fr_rev_002_tabs_switch_between_revisions_and_counters', async () => {
    await setup(DocumentPage, api(get), { db: 'shop', coll: 'orders', id: '"a1"' });
    const revisions = await screen.findByRole('tab', { name: 'Revisions' });
    expect(revisions.getAttribute('aria-selected')).toBe('true');
    expect(await screen.findByText('No revisions')).toBeTruthy();
    // Arrow keys move along the tab list (ARIA tabs pattern).
    revisions.focus();
    await userEvent.keyboard('{ArrowRight}');
    const counters = screen.getByRole('tab', { name: 'Counters' });
    expect(counters.getAttribute('aria-selected')).toBe('true');
    expect(document.activeElement).toBe(counters);
    expect(await screen.findByRole('table', { name: 'Counters' })).toBeTruthy();
    expect(screen.getByRole('tabpanel', { name: 'Counters' })).toBeTruthy();
  });

  it('fr_rev_002_a_new_document_has_no_tabs', async () => {
    await setup(DocumentPage, api(never), { db: 'shop', coll: 'orders' });
    await screen.findByRole('button', { name: 'Insert document' });
    expect(screen.queryByRole('tablist')).toBeNull();
  });
});

describe('S07 revision bin', () => {
  const deleted = [
    { _id: 'gone', _rev: 'r9', _updatedAt: { $date: '2026-01-03T00:00:00.000Z' }, total: 1 },
  ];

  it('fr_rev_002_restores_a_deleted_document_and_refreshes_the_list', async () => {
    let bin: unknown[] = deleted;
    const a = api((p) =>
      Promise.resolve(p.endsWith('/deleted-revisions') ? { documents: bin } : { documents: [] }),
    );
    a.request.mockImplementation(() => {
      bin = [];
      return Promise.resolve({ document: deleted[0], inserted: true });
    });
    await setup(DocumentsPage, a, { db: 'shop', coll: 'orders' });
    await press(await screen.findByRole('button', { name: 'Revision bin' }));
    const dialog = await screen.findByRole('dialog', { name: 'Revision bin of orders' });
    await waitFor(() => expect(within(dialog).getByText('"gone"')).toBeTruthy());
    await press(within(dialog).getByRole('button', { name: 'Restore document "gone"' }));
    await waitFor(() =>
      expect(a.request).toHaveBeenCalledWith('post', `${DOC}/revisions/{rev}/revert`, {
        path: { db: 'shop', coll: 'orders', id: '"gone"', rev: 'r9' },
      }),
    );
    await waitFor(() => expect(within(dialog).getByText('The revision bin is empty')).toBeTruthy());
    const listCalls = () => a.get.mock.calls.filter((c) => c[0] === `${BASE}/documents`).length;
    const before = listCalls();
    // The footer button (the header's × is also named "Close").
    const close = within(dialog).getAllByRole('button', { name: 'Close' }).at(-1);
    if (close) await press(close);
    await waitFor(() => expect(listCalls()).toBe(before + 1));
  });

  it('tc_gui_006_restore_is_hidden_without_update_and_insert', async () => {
    const a = api((p) =>
      Promise.resolve(
        p.endsWith('/deleted-revisions') ? { documents: deleted } : { documents: [] },
      ),
    );
    await setup(DocumentsPage, a, { db: 'shop', coll: 'orders' }, (x) => x !== 'insert');
    await press(await screen.findByRole('button', { name: 'Revision bin' }));
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => expect(within(dialog).getByText('"gone"')).toBeTruthy());
    expect(within(dialog).queryByRole('button', { name: /^Restore/ })).toBeNull();
  });
});
