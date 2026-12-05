import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';

/** One side of a diff row: the 1-based line number and its text. */
export interface DiffCell {
  n: number;
  text: string;
}

/**
 * One row of a side-by-side diff. `same`: both sides equal; `change`: a removed line paired with
 * an added one; `del` / `add`: a line on one side only.
 */
export interface DiffRow {
  kind: 'same' | 'change' | 'del' | 'add';
  left?: DiffCell;
  right?: DiffCell;
}

/**
 * Above this many cells of the LCS table the middle part is shown as replaced wholesale: the
 * table is O(n·m) in time and memory, and a 16 MiB document (system-overview.md §9) must not
 * freeze the tab. Most edits touch a few lines, which the common prefix / suffix trim isolates.
 */
export const MAX_LCS_CELLS = 2_000_000;

/**
 * Line diff of `a` (left) against `b` (right) for the S08 revision viewer (angular-gui.md §S08).
 * Trims the common prefix and suffix, runs a longest-common-subsequence on the rest, then pairs
 * each run of removed lines with the run of added lines that follows it, so a changed value
 * appears on one row with the old text left and the new text right.
 */
export function lineDiff(a: string, b: string): DiffRow[] {
  const l = a.split('\n');
  const r = b.split('\n');
  let start = 0;
  while (start < l.length && start < r.length && l[start] === r[start]) start++;
  let endL = l.length;
  let endR = r.length;
  while (endL > start && endR > start && l[endL - 1] === r[endR - 1]) {
    endL--;
    endR--;
  }
  // Edit script over the middle part: 's' same, 'd' left only, 'a' right only.
  const ops: ('s' | 'd' | 'a')[] = [];
  const n = endL - start;
  const m = endR - start;
  if (n * m > MAX_LCS_CELLS) {
    ops.push(...Array<'d'>(n).fill('d'), ...Array<'a'>(m).fill('a'));
  } else {
    // lcs[i][j]: LCS length of l[start+i..endL) and r[start+j..endR), filled backwards so the
    // walk below can go forwards and emit removals before additions.
    const lcs = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
    for (let i = n - 1; i >= 0; i--) {
      for (let j = m - 1; j >= 0; j--) {
        lcs[i][j] =
          l[start + i] === r[start + j]
            ? lcs[i + 1][j + 1] + 1
            : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
      }
    }
    let i = 0;
    let j = 0;
    while (i < n || j < m) {
      if (i < n && j < m && l[start + i] === r[start + j]) {
        ops.push('s');
        i++;
        j++;
      } else if (j >= m || (i < n && lcs[i + 1][j] >= lcs[i][j + 1])) {
        ops.push('d');
        i++;
      } else {
        ops.push('a');
        j++;
      }
    }
  }

  const rows: DiffRow[] = [];
  for (let k = 0; k < start; k++)
    rows.push({ kind: 'same', left: { n: k + 1, text: l[k] }, right: { n: k + 1, text: r[k] } });
  let li = start;
  let ri = start;
  for (let k = 0; k < ops.length;) {
    if (ops[k] === 's') {
      rows.push({
        kind: 'same',
        left: { n: li + 1, text: l[li] },
        right: { n: ri + 1, text: r[ri] },
      });
      li++;
      ri++;
      k++;
      continue;
    }
    const dels: DiffCell[] = [];
    const adds: DiffCell[] = [];
    while (k < ops.length && ops[k] === 'd') {
      dels.push({ n: li + 1, text: l[li] });
      li++;
      k++;
    }
    while (k < ops.length && ops[k] === 'a') {
      adds.push({ n: ri + 1, text: r[ri] });
      ri++;
      k++;
    }
    for (let p = 0; p < Math.max(dels.length, adds.length); p++) {
      const left = dels[p];
      const right = adds[p];
      rows.push({ kind: left && right ? 'change' : left ? 'del' : 'add', left, right });
    }
  }
  for (let k = 0; li + k < l.length; k++)
    rows.push({
      kind: 'same',
      left: { n: li + k + 1, text: l[li + k] },
      right: { n: ri + k + 1, text: r[ri + k] },
    });
  return rows;
}

/**
 * Side-by-side diff table (S08 Revisions): old text left, new text right. Changed lines use
 * `<del>` / `<ins>` and the gutter marks them − / +, so the change is conveyed by semantics and
 * text, not by colour alone (§2 accessibility). The frame scrolls and is focusable, so keyboard
 * users can scroll it. Only the `.rg-diff-t` elements preserve white space: the template's own
 * line breaks around them must not show up as indentation.
 */
@Component({
  selector: 'rg-json-diff',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div
      class="rg-diff"
      role="region"
      tabindex="0"
      [attr.aria-label]="caption()"
      [style.max-height.px]="maxHeight()"
    >
      <table class="rg-diff-table">
        <caption class="cdk-visually-hidden">
          {{
            caption()
          }}
        </caption>
        <thead>
          <tr>
            <th scope="col" colspan="2">{{ leftLabel() }}</th>
            <th scope="col" colspan="2">{{ rightLabel() }}</th>
          </tr>
        </thead>
        <tbody>
          @for (row of rows(); track $index) {
            <tr [class]="'rg-diff-' + row.kind">
              <td class="rg-diff-n" aria-hidden="true">
                {{ row.left?.n }}{{ row.left && row.kind !== 'same' ? ' −' : '' }}
              </td>
              <td class="rg-diff-l">
                @if (row.left; as c) {
                  @if (row.kind === 'same') {
                    <span class="rg-diff-t">{{ c.text }}</span>
                  } @else {
                    <del class="rg-diff-t">{{ c.text }}</del>
                  }
                }
              </td>
              <td class="rg-diff-n" aria-hidden="true">
                {{ row.right?.n }}{{ row.right && row.kind !== 'same' ? ' +' : '' }}
              </td>
              <td class="rg-diff-r">
                @if (row.right; as c) {
                  @if (row.kind === 'same') {
                    <span class="rg-diff-t">{{ c.text }}</span>
                  } @else {
                    <ins class="rg-diff-t">{{ c.text }}</ins>
                  }
                }
              </td>
            </tr>
          }
        </tbody>
      </table>
    </div>
    <p class="rg-hint" role="status">{{ summary() }}</p>
  `,
})
export class JsonDiff {
  readonly left = input.required<string>();
  readonly right = input.required<string>();
  readonly leftLabel = input.required<string>();
  readonly rightLabel = input.required<string>();
  readonly caption = input.required<string>();
  readonly maxHeight = input(440);

  protected readonly rows = computed(() => lineDiff(this.left(), this.right()));
  protected readonly summary = computed(() => {
    const changed = this.rows().filter((r) => r.kind !== 'same').length;
    return changed === 0
      ? $localize`:@@data.diff.identical:The two versions are identical.`
      : $localize`:@@data.diff.changed:${changed}:count: lines differ.`;
  });
}
