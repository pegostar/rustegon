import {
  ChangeDetectionStrategy,
  Component,
  computed,
  inject,
  input,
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
import { FIELD } from '../../shared/field';
import { Icon } from '../../shared/icon';
import { Skeleton } from '../../shared/skeleton';

/** Counter names have 1–1024 bytes (data-model.md §10, PD-282). */
export const MAX_COUNTER_NAME_BYTES = 1024;

/**
 * Parses a delta typed by the user: a non-zero integer that JSON numbers carry exactly. The
 * server takes any int64 (FR-CNT-001), but beyond 2^53 a JavaScript number would silently send a
 * different value, so the form refuses it instead.
 */
export function parseDelta(text: string): number | undefined {
  const t = text.trim();
  if (!/^[+-]?\d+$/.test(t)) return undefined;
  const n = Number(t);
  return Number.isSafeInteger(n) && n !== 0 ? n : undefined;
}

/** Whether `name` is a valid counter name (non-empty, at most 1024 UTF-8 bytes). */
export function validCounterName(name: string): boolean {
  const bytes = new TextEncoder().encode(name).length;
  return bytes >= 1 && bytes <= MAX_COUNTER_NAME_BYTES;
}

interface Counter {
  name: string;
  value?: number | null;
}

/**
 * S08 Counters tab (angular-gui.md §S08, FR-CNT-001): the document's counters in name order
 * (`GET …/counters`), increment / decrement by a step, delete (PD-320) and "add counter", which
 * is an increment of a new name (a counter exists once incremented). Every write is one
 * `POST …/counters` and the list is read again afterwards, so concurrent increments by other
 * clients show up too. Writes need `update`; without it the controls are hidden.
 */
@Component({
  selector: 'rg-counters-panel',
  imports: [...FIELD, EmptyState, ErrorPanel, Icon, Skeleton],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (failure(); as f) {
      <div class="mb-3"><rg-error-panel [error]="f" /></div>
    }
    @if (canWrite()) {
      <form
        class="rg-counter-form"
        (submit)="$event.preventDefault(); add(newName.value, newDelta.value)"
        novalidate
      >
        <rg-field>
          <label rgLabel i18n="@@data.counters.name">Counter name</label>
          <input rgControl #newName class="rg-mono" autocomplete="off" spellcheck="false" />
          @if (nameError()) {
            <rg-error i18n="@@data.counters.nameInvalid">Enter a name of 1 to 1024 bytes.</rg-error>
          }
        </rg-field>
        <rg-field>
          <label rgLabel i18n="@@data.counters.amount">Amount</label>
          <input rgControl #newDelta inputmode="numeric" autocomplete="off" value="1" />
          @if (amountError()) {
            <rg-error i18n="@@data.counters.deltaInvalid">Enter a non-zero whole number.</rg-error>
          }
        </rg-field>
        <div class="rg-filter-actions">
          <button class="btn btn-primary" type="submit" [disabled]="busy()">
            <rg-icon name="add" /><span i18n="@@data.counters.add">Add counter</span>
          </button>
        </div>
      </form>
    }

    <!-- Only the first load shows the skeleton: a reload after a write keeps the table, and so
         the focus on the button just pressed. -->
    <rg-skeleton [loading]="counters.status() === 'loading'" [lines]="3">
      @if (counters.error(); as e) {
        <rg-error-panel [error]="e" (retry)="counters.reload()" />
      } @else if (counters.value(); as list) {
        @if (list.length === 0) {
          <rg-empty-state
            icon="chart"
            i18n-heading="@@data.counters.empty"
            heading="No counters"
            i18n-message="@@data.counters.emptyMessage"
            message="Counters are numbers stored with the document that many clients can increment without conflicts."
          />
        } @else {
          @if (canWrite()) {
            <rg-field class="rg-counter-step">
              <label rgLabel i18n="@@data.counters.step">Step</label>
              <input
                rgControl
                inputmode="numeric"
                autocomplete="off"
                [value]="stepText()"
                (input)="stepText.set($any($event.target).value)"
              />
              @if (step() === undefined) {
                <rg-error i18n="@@data.counters.deltaInvalid"
                  >Enter a non-zero whole number.</rg-error
                >
              }
            </rg-field>
          }
          <div class="rg-table">
            <table class="table table-hover">
              <caption class="cdk-visually-hidden" i18n="@@data.counters.caption">
                Counters
              </caption>
              <thead>
                <tr>
                  <th scope="col" i18n="@@data.counters.colName">Name</th>
                  <th scope="col" class="text-end" i18n="@@data.counters.colValue">Value</th>
                  @if (canWrite()) {
                    <th scope="col" i18n="@@data.counters.colActions">Actions</th>
                  }
                </tr>
              </thead>
              <tbody>
                @for (c of list; track c.name) {
                  <tr>
                    <th scope="row">
                      <code>{{ c.name }}</code>
                    </th>
                    <td class="text-end rg-mono">{{ c.value ?? '—' }}</td>
                    @if (canWrite()) {
                      <td class="rg-row-actions">
                        <button
                          class="btn btn-glass btn-sm"
                          type="button"
                          [disabled]="busy() || step() === undefined"
                          [attr.aria-label]="incrementLabel(c.name)"
                          (click)="change(c.name, 1)"
                        >
                          <rg-icon name="add" [size]="16" /><span aria-hidden="true">{{
                            step() ?? ''
                          }}</span>
                        </button>
                        <button
                          class="btn btn-glass btn-sm"
                          type="button"
                          [disabled]="busy() || step() === undefined"
                          [attr.aria-label]="decrementLabel(c.name)"
                          (click)="change(c.name, -1)"
                        >
                          <span aria-hidden="true">−{{ step() ?? '' }}</span>
                        </button>
                        <button
                          class="btn btn-ghost btn-sm danger"
                          type="button"
                          [disabled]="busy()"
                          [attr.aria-label]="deleteLabel(c.name)"
                          (click)="remove(c.name)"
                        >
                          <rg-icon name="delete" [size]="16" /><span i18n="@@data.counters.delete"
                            >Delete</span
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
  `,
})
export class CountersPanel {
  readonly db = input.required<string>();
  readonly coll = input.required<string>();
  /** The `_id` as extended-JSON text (PD-135). */
  readonly id = input.required<string>();
  private readonly api = inject(ApiClient);
  private readonly dialog = inject(Dialogs);
  private readonly notify = inject(NotificationService);
  private readonly perms = inject(PermissionsService);

  protected readonly canWrite = computed(() => this.perms.can('update', { db: this.db() }));
  protected readonly busy = signal(false);
  protected readonly failure = signal<unknown>(undefined);
  protected readonly nameError = signal(false);
  protected readonly amountError = signal(false);
  protected readonly stepText = signal('1');
  protected readonly step = computed(() => parseDelta(this.stepText()));

  protected readonly counters = resource({
    params: () => ({ db: this.db(), coll: this.coll(), id: this.id() }),
    loader: async ({ params }) => {
      const r = await this.api.get(
        '/api/v1/databases/{db}/collections/{coll}/documents/{id}/counters',
        { path: params },
      );
      return r.counters as Counter[];
    },
  });

  protected incrementLabel(name: string): string {
    return $localize`:@@data.counters.increment:Increment ${name}:name: by ${this.step() ?? ''}:step:`;
  }

  protected decrementLabel(name: string): string {
    return $localize`:@@data.counters.decrement:Decrement ${name}:name: by ${this.step() ?? ''}:step:`;
  }

  protected deleteLabel(name: string): string {
    return $localize`:@@data.counters.deleteLabel:Delete counter ${name}:name:`;
  }

  protected async add(name: string, amount: string): Promise<void> {
    const delta = parseDelta(amount);
    this.nameError.set(!validCounterName(name));
    this.amountError.set(delta === undefined);
    if (this.nameError() || delta === undefined) return;
    await this.write(
      { increments: [{ name, delta }] },
      () => $localize`:@@data.counters.added:Counter ${name}:name: changed by ${delta}:delta:.`,
    );
  }

  protected async change(name: string, sign: 1 | -1): Promise<void> {
    const step = this.step();
    if (step === undefined) return;
    const delta = sign * step;
    await this.write(
      { increments: [{ name, delta }] },
      () => $localize`:@@data.counters.added:Counter ${name}:name: changed by ${delta}:delta:.`,
    );
  }

  protected async remove(name: string): Promise<void> {
    const ok = await confirm(this.dialog, {
      title: $localize`:@@data.counters.deleteTitle:Delete counter`,
      message: $localize`:@@data.counters.deleteMessage:This deletes counter ${name}:name:; a later increment starts again from 0.`,
      confirmLabel: $localize`:@@data.counters.deleteTitle:Delete counter`,
    });
    if (!ok) return;
    await this.write(
      { deletes: [name] },
      () => $localize`:@@data.counters.deleted:Counter ${name}:name: deleted.`,
    );
  }

  private async write(
    body: { deletes?: string[]; increments?: { name: string; delta: number }[] },
    done: () => string,
  ): Promise<void> {
    this.busy.set(true);
    this.failure.set(undefined);
    try {
      await this.api.request(
        'post',
        '/api/v1/databases/{db}/collections/{coll}/documents/{id}/counters',
        { path: { db: this.db(), coll: this.coll(), id: this.id() }, body },
      );
      void this.notify.announce(done());
      this.counters.reload();
    } catch (e) {
      this.failure.set(e);
    } finally {
      this.busy.set(false);
    }
  }
}
