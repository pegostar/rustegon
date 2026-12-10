import { ChangeDetectionStrategy, Component, inject, resource, signal } from '@angular/core';
import { NgbActiveModal } from '@ng-bootstrap/ng-bootstrap/modal';
import { ApiClient } from '../../api/api-client';
import { NotificationService } from '../../core/notification.service';
import { Dialog, DIALOG_DATA } from '../../shared/dialog';
import { EmptyState } from '../../shared/empty-state';
import { ErrorPanel } from '../../shared/error-panel';
import { Icon } from '../../shared/icon';
import { Skeleton } from '../../shared/skeleton';
import { Doc } from './documents.page';
import { fieldText } from './revisions.panel';

export interface RevisionBinData {
  db: string;
  coll: string;
  /** Restore needs `update` and `insert` (protocol.md §4); without them the action is hidden. */
  canRestore: boolean;
}

interface BinEntry {
  /** The `_id` as extended-JSON text, the `{id}` path segment (PD-135). */
  id: string;
  rev: string;
  updatedAt: string;
}

/**
 * Revision bin of a collection (angular-gui.md §S08, FR-REV-002, PD-283): the newest revision of
 * each deleted document that kept revisions (`GET …/deleted-revisions`), each restorable with
 * `POST …/documents/{id}/revisions/{rev}/revert` (an insert, since no live version exists).
 * Restoring creates data and destroys none, so it asks for no confirmation. The dialog closes
 * with `true` when something was restored, so the documents page refreshes its list.
 */
@Component({
  selector: 'rg-revision-bin-dialog',
  imports: [Dialog, EmptyState, ErrorPanel, Icon, Skeleton],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <rg-dialog [heading]="heading">
      @if (failure(); as f) {
        <div class="mb-3"><rg-error-panel [error]="f" /></div>
      }
      <!-- A reload after a restore keeps the table (and the focus) until the new list arrives. -->
      <rg-skeleton [loading]="bin.status() === 'loading'" [lines]="3">
        @if (bin.error(); as e) {
          <rg-error-panel [error]="e" (retry)="bin.reload()" />
        } @else if (bin.value(); as list) {
          @if (list.length === 0) {
            <rg-empty-state
              icon="history"
              i18n-heading="@@data.bin.empty"
              heading="The revision bin is empty"
              i18n-message="@@data.bin.emptyMessage"
              message="Deleted documents appear here when the collection keeps revisions."
            />
          } @else {
            <div class="rg-table">
              <table class="table table-hover">
                <caption class="cdk-visually-hidden" i18n="@@data.bin.caption">
                  Deleted documents with revisions
                </caption>
                <thead>
                  <tr>
                    <th scope="col">_id</th>
                    <th scope="col">_rev</th>
                    <th scope="col">_updatedAt</th>
                    @if (data.canRestore) {
                      <th scope="col" i18n="@@data.bin.colActions">Actions</th>
                    }
                  </tr>
                </thead>
                <tbody>
                  @for (d of list; track d.id) {
                    <tr>
                      <th scope="row">
                        <code>{{ d.id }}</code>
                      </th>
                      <td>
                        <code>{{ d.rev }}</code>
                      </td>
                      <td>{{ d.updatedAt }}</td>
                      @if (data.canRestore) {
                        <td>
                          <button
                            class="btn btn-glass btn-sm"
                            type="button"
                            [disabled]="busy()"
                            [attr.aria-label]="restoreLabel(d.id)"
                            (click)="restore(d)"
                          >
                            <rg-icon name="history" [size]="16" /><span i18n="@@data.bin.restore"
                              >Restore</span
                            >
                          </button>
                        </td>
                      }
                    </tr>
                  }
                </tbody>
              </table>
            </div>
          }
        }
      </rg-skeleton>
      <ng-container rgDialogActions>
        <button
          class="btn btn-glass"
          type="button"
          (click)="modal.close(restored())"
          i18n="@@data.bin.close"
        >
          Close
        </button>
      </ng-container>
    </rg-dialog>
  `,
})
export class RevisionBinDialog {
  protected readonly data = inject(DIALOG_DATA) as RevisionBinData;
  protected readonly modal = inject(NgbActiveModal);
  private readonly api = inject(ApiClient);
  private readonly notify = inject(NotificationService);
  protected readonly heading = $localize`:@@data.bin.heading:Revision bin of ${this.data.coll}:coll:`;
  protected readonly busy = signal(false);
  protected readonly failure = signal<unknown>(undefined);
  protected readonly restored = signal(false);

  protected readonly bin = resource({
    loader: async () => {
      const r = await this.api.get('/api/v1/databases/{db}/collections/{coll}/deleted-revisions', {
        path: { db: this.data.db, coll: this.data.coll },
      });
      return (r.documents as Doc[]).map((d): BinEntry => ({
        id: JSON.stringify(d['_id']),
        rev: fieldText(d['_rev']),
        updatedAt: fieldText(d['_updatedAt']),
      }));
    },
  });

  protected restoreLabel(id: string): string {
    return $localize`:@@data.bin.restoreLabel:Restore document ${id}:id:`;
  }

  protected async restore(d: BinEntry): Promise<void> {
    this.busy.set(true);
    this.failure.set(undefined);
    try {
      await this.api.request(
        'post',
        '/api/v1/databases/{db}/collections/{coll}/documents/{id}/revisions/{rev}/revert',
        { path: { db: this.data.db, coll: this.data.coll, id: d.id, rev: d.rev } },
      );
      this.restored.set(true);
      void this.notify.announce($localize`:@@data.bin.restored:Document ${d.id}:id: restored.`);
      this.bin.reload();
    } catch (e) {
      this.failure.set(e);
    } finally {
      this.busy.set(false);
    }
  }
}
