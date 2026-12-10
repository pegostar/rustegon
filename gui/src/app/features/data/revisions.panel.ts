import {
  ChangeDetectionStrategy,
  Component,
  computed,
  inject,
  input,
  output,
  resource,
  signal,
} from '@angular/core';
import { ApiClient } from '../../api/api-client';
import { NotificationService } from '../../core/notification.service';
import { PermissionsService } from '../../core/permissions.service';
import { confirm } from '../../shared/confirm-dialog';
import { Dialogs } from '../../shared/dialog';
import { EmptyState } from '../../shared/empty-state';
import { ErrorPanel } from '../../shared/error-panel';
import { Icon } from '../../shared/icon';
import { Skeleton } from '../../shared/skeleton';
import { splitDocument } from './doc-fields';
import { Doc } from './documents.page';
import { JsonDiff } from './json-diff';

/** Revisions listed at most; retention (`MAX`, data-model.md §11) usually keeps fewer. */
export const REVISION_LIMIT = 100;

/**
 * Text of a server-maintained field for display: `_updatedAt` is extended JSON
 * (`{"$date": "…"}`, data-model.md §1), `_rev` a string.
 */
export function fieldText(v: unknown): string {
  if (v === undefined || v === null) return '';
  if (typeof v === 'string') return v;
  if (typeof v === 'object' && typeof (v as { $date?: unknown }).$date === 'string')
    return (v as { $date: string }).$date;
  return JSON.stringify(v);
}

/**
 * The text a revision diff compares: the user fields only, since `_rev` and the timestamps
 * differ between any two versions and would make every diff non-empty.
 */
export function diffText(doc: Doc): string {
  return JSON.stringify(splitDocument(doc).body, null, 2);
}

/**
 * S08 Revisions tab (angular-gui.md §S08, FR-REV-002, PD-283): the stored revisions of the
 * document newest first (`GET …/revisions`; the current version is not a revision), a
 * side-by-side diff of the selected revision (read by its `_rev`, `GET …/revisions/{rev}`)
 * against the current document, and revert (`POST …/revisions/{rev}/revert`, which writes the
 * revision as a new version and needs `update` and `insert`). Revisions are off by default, so
 * the empty state says how to enable them.
 */
@Component({
  selector: 'rg-revisions-panel',
  imports: [EmptyState, ErrorPanel, Icon, JsonDiff, Skeleton],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (failure(); as f) {
      <div class="mb-3"><rg-error-panel [error]="f" /></div>
    }
    <rg-skeleton [loading]="revisions.isLoading()" [lines]="3">
      @if (revisions.error(); as e) {
        <rg-error-panel [error]="e" (retry)="revisions.reload()" />
      } @else if (revisions.value(); as list) {
        @if (list.length === 0) {
          <rg-empty-state
            icon="history"
            i18n-heading="@@data.revisions.empty"
            heading="No revisions"
            i18n-message="@@data.revisions.emptyMessage"
            message="Either the document has not changed since it was inserted, or the collection keeps no revisions. To keep them, run in the query editor:"
          >
            <code class="rg-mono">{{ enableStatement() }}</code>
          </rg-empty-state>
        } @else {
          <div class="rg-table">
            <table class="table table-hover">
              <caption class="cdk-visually-hidden" i18n="@@data.revisions.caption">
                Revisions, newest first
              </caption>
              <thead>
                <tr>
                  <th scope="col">_rev</th>
                  <th scope="col">_updatedAt</th>
                  <th scope="col" i18n="@@data.revisions.colActions">Actions</th>
                </tr>
              </thead>
              <tbody>
                @for (r of list; track r.rev) {
                  <tr [class.table-active]="r.rev === selected()">
                    <th scope="row">
                      <code>{{ r.rev }}</code>
                    </th>
                    <td>{{ r.updatedAt }}</td>
                    <td class="rg-row-actions">
                      <button
                        class="btn btn-glass btn-sm"
                        type="button"
                        [attr.aria-pressed]="r.rev === selected()"
                        [attr.aria-label]="compareLabel(r.rev)"
                        (click)="select(r.rev)"
                      >
                        <rg-icon name="swap" [size]="16" /><span i18n="@@data.revisions.compare"
                          >Compare</span
                        >
                      </button>
                      @if (canRevert()) {
                        <button
                          class="btn btn-ghost btn-sm"
                          type="button"
                          [disabled]="busy()"
                          [attr.aria-label]="revertLabel(r.rev)"
                          (click)="revert(r.rev)"
                        >
                          <rg-icon name="history" [size]="16" /><span i18n="@@data.revisions.revert"
                            >Revert</span
                          >
                        </button>
                      }
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
          @if (selected(); as rev) {
            <section class="rg-diff-section" aria-labelledby="rg-rev-diff">
              <h3 id="rg-rev-diff" class="h6" i18n="@@data.revisions.diffHeading">
                Revision {{ rev }} compared with the current document
              </h3>
              <rg-skeleton [loading]="revision.isLoading()" [lines]="4">
                @if (revision.error(); as e) {
                  <rg-error-panel [error]="e" (retry)="revision.reload()" />
                } @else if (revision.value(); as old) {
                  <rg-json-diff
                    [left]="old"
                    [right]="currentText()"
                    [leftLabel]="revisionLabel(rev)"
                    i18n-rightLabel="@@data.revisions.current"
                    rightLabel="Current document"
                    [caption]="diffCaption(rev)"
                  />
                }
              </rg-skeleton>
            </section>
          }
        }
      }
    </rg-skeleton>
  `,
})
export class RevisionsPanel {
  readonly db = input.required<string>();
  readonly coll = input.required<string>();
  /** The `_id` as extended-JSON text (PD-135). */
  readonly id = input.required<string>();
  /** The stored current version (with its server-maintained fields). */
  readonly current = input.required<Doc>();
  /** Emits the `_rev` reverted to, so the editor reloads the document it shows. */
  readonly reverted = output<string>();
  private readonly api = inject(ApiClient);
  private readonly dialog = inject(Dialogs);
  private readonly notify = inject(NotificationService);
  private readonly perms = inject(PermissionsService);

  protected readonly canRevert = computed(
    () =>
      this.perms.can('update', { db: this.db() }) && this.perms.can('insert', { db: this.db() }),
  );
  protected readonly busy = signal(false);
  protected readonly failure = signal<unknown>(undefined);
  protected readonly selected = signal<string | undefined>(undefined);
  protected readonly currentText = computed(() => diffText(this.current()));
  protected readonly enableStatement = computed(
    () => `ALTER COLLECTION ${this.coll()} SET REVISIONS (ENABLED, MAX 10)`,
  );

  protected readonly revisions = resource({
    // The current `_rev` is a parameter so that saving the document in the editor (a new
    // version, the old one becoming a revision) lists the revisions again.
    params: () => ({
      db: this.db(),
      coll: this.coll(),
      id: this.id(),
      rev: fieldText(this.current()['_rev']),
    }),
    loader: async ({ params: { db, coll, id } }) => {
      const r = await this.api.get(
        '/api/v1/databases/{db}/collections/{coll}/documents/{id}/revisions',
        { path: { db, coll, id }, query: { limit: REVISION_LIMIT } },
      );
      return (r.revisions as Doc[]).map((d) => ({
        rev: fieldText(d['_rev']),
        updatedAt: fieldText(d['_updatedAt']),
      }));
    },
  });

  protected readonly revision = resource({
    params: () => {
      const rev = this.selected();
      return rev === undefined
        ? undefined
        : { db: this.db(), coll: this.coll(), id: this.id(), rev };
    },
    loader: async ({ params }) => {
      const r = await this.api.get(
        '/api/v1/databases/{db}/collections/{coll}/documents/{id}/revisions/{rev}',
        { path: params },
      );
      return diffText(r.document as Doc);
    },
  });

  protected select(rev: string): void {
    this.selected.set(this.selected() === rev ? undefined : rev);
  }

  protected compareLabel(rev: string): string {
    return $localize`:@@data.revisions.compareLabel:Compare revision ${rev}:rev: with the current document`;
  }

  protected revertLabel(rev: string): string {
    return $localize`:@@data.revisions.revertLabel:Revert to revision ${rev}:rev:`;
  }

  protected revisionLabel(rev: string): string {
    return $localize`:@@data.revisions.revisionLabel:Revision ${rev}:rev:`;
  }

  protected diffCaption(rev: string): string {
    return $localize`:@@data.revisions.diffCaption:Differences between revision ${rev}:rev: (left) and the current document (right)`;
  }

  protected async revert(rev: string): Promise<void> {
    const ok = await confirm(this.dialog, {
      title: $localize`:@@data.revisions.revertTitle:Revert document`,
      message: $localize`:@@data.revisions.revertMessage:This writes revision ${rev}:rev: as the new current version of the document.`,
      confirmLabel: $localize`:@@data.revisions.revertTitle:Revert document`,
    });
    if (!ok) return;
    this.busy.set(true);
    this.failure.set(undefined);
    try {
      await this.api.request(
        'post',
        '/api/v1/databases/{db}/collections/{coll}/documents/{id}/revisions/{rev}/revert',
        { path: { db: this.db(), coll: this.coll(), id: this.id(), rev } },
      );
      this.notify.toast(
        $localize`:@@data.revisions.reverted:Document reverted to revision ${rev}:rev:.`,
      );
      this.selected.set(undefined);
      // The replaced version is now a revision too (when revisions are on): list again. The
      // editor reloads the document it shows.
      this.revisions.reload();
      this.reverted.emit(rev);
    } catch (e) {
      this.failure.set(e);
    } finally {
      this.busy.set(false);
    }
  }
}
