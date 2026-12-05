import { JsonPipe } from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  computed,
  inject,
  resource,
  signal,
} from '@angular/core';
import { ApiClient } from '../../api/api-client';
import { ApiError } from '../../api/api-error';
import type { components } from '../../api/schema';
import { NotificationService } from '../../core/notification.service';
import { PermissionsService } from '../../core/permissions.service';
import { CodeBlock } from '../../shared/code-block';
import { confirm } from '../../shared/confirm-dialog';
import { DataGrid, GridColumn } from '../../shared/data-grid';
import { Dialogs } from '../../shared/dialog';
import { EmptyState } from '../../shared/empty-state';
import { ErrorPanel } from '../../shared/error-panel';
import { FIELD } from '../../shared/field';
import { formatDuration } from '../../shared/format';
import { Icon } from '../../shared/icon';
import { Skeleton } from '../../shared/skeleton';
import { fitGrid } from '../data/documents.page';
import { ChangesNav } from './changes.page';

type Subscription = components['schemas']['SubscriptionJson'];

export interface SubscriptionRow {
  name: string;
  scope: string;
  filter: string;
  mode: string;
  behind: string;
  created: string;
}

export interface SubscriptionForm {
  name: string;
  database: string;
  collection: string;
  filter: string;
  concurrent: boolean;
  partitions: number;
}

const EMPTY: SubscriptionForm = {
  name: '',
  database: '',
  collection: '',
  filter: '',
  concurrent: false,
  partitions: 8,
};

/**
 * How far the slowest partition is behind `nowMs`: the age of the oldest acknowledged frontier
 * (PD-355). It also grows while nothing changes, since a frontier moves only with an
 * acknowledgement.
 */
export function behindMs(s: Subscription, nowMs: number): number {
  const oldest = s.frontiers
    .map((f) => Number(BigInt(f.timestamp.wallNs) / 1_000_000n))
    .reduce((a, b) => Math.min(a, b), nowMs);
  return Math.max(0, nowMs - oldest);
}

export function toRow(s: Subscription, nowMs: number): SubscriptionRow {
  return {
    name: s.name,
    scope: s.database ? (s.collection ? `${s.database}.${s.collection}` : s.database) : '*',
    filter: s.filter ?? '',
    mode: s.mode === 'concurrent' ? `concurrent × ${s.partitions}` : s.mode,
    behind: formatDuration(behindMs(s, nowMs)),
    created: new Date(s.createdAtUnixMs).toISOString(),
  };
}

/**
 * S13 subscriptions (angular-gui.md §4; R1 scope PD-357): the durable data subscriptions with
 * the age of their acknowledged frontier, create and delete. Consuming is a driver's job
 * (`ChangeStreamService.Consume`, PD-355).
 */
@Component({
  selector: 'rg-subscriptions-page',
  imports: [
    ...FIELD,
    JsonPipe,
    ChangesNav,
    CodeBlock,
    DataGrid,
    EmptyState,
    ErrorPanel,
    Icon,
    Skeleton,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <header class="rg-page-header">
      <div class="rg-title">
        <span class="rg-title-icon"><rg-icon name="history" [size]="22" /></span>
        <h1 i18n="@@subs.heading">Subscriptions</h1>
      </div>
      <div class="rg-actions">
        <button class="btn btn-glass" type="button" (click)="list.reload()">
          <rg-icon name="refresh" /><span i18n="@@subs.refresh">Refresh</span>
        </button>
        @if (canManage() && !creating()) {
          <button class="btn btn-primary" type="button" (click)="openCreate()">
            <rg-icon name="add" /><span i18n="@@subs.create">Create subscription</span>
          </button>
        }
      </div>
    </header>
    <rg-changes-nav />

    <div class="rg-stack rg-stagger">
      @if (creating()) {
        <form
          class="rg-panel rg-glide"
          (submit)="$event.preventDefault(); create()"
          novalidate
          aria-labelledby="sub-create-h"
        >
          <div class="rg-panel-head">
            <h2 id="sub-create-h">
              <rg-icon name="add" [size]="20" /><span i18n="@@subs.createHeading"
                >New subscription</span
              >
            </h2>
          </div>
          <div class="rg-form-grid">
            <rg-field>
              <label rgLabel i18n="@@subs.name">Name</label>
              <input
                rgControl
                class="rg-mono"
                name="name"
                autocomplete="off"
                [value]="form().name"
                (input)="patch({ name: $any($event.target).value })"
              />
              @if (submitted() && nameError()) {
                <rg-error>{{ nameError() }}</rg-error>
              }
            </rg-field>
            <rg-field>
              <label rgLabel i18n="@@subs.database">Database</label>
              <input
                rgControl
                class="rg-mono"
                name="database"
                autocomplete="off"
                [value]="form().database"
                (input)="patch({ database: $any($event.target).value })"
              />
              <rg-hint i18n="@@subs.databaseHint">Empty: every database of the cluster.</rg-hint>
            </rg-field>
            <rg-field>
              <label rgLabel i18n="@@subs.collection">Collection</label>
              <input
                rgControl
                class="rg-mono"
                name="collection"
                autocomplete="off"
                [value]="form().collection"
                (input)="patch({ collection: $any($event.target).value })"
              />
              <rg-hint i18n="@@subs.collectionHint"
                >Empty: every collection of the database.</rg-hint
              >
              @if (submitted() && collectionError()) {
                <rg-error>{{ collectionError() }}</rg-error>
              }
            </rg-field>
            <rg-field>
              <label rgLabel i18n="@@subs.filter">Filter (optional RGQL expression)</label>
              <input
                rgControl
                class="rg-mono"
                name="filter"
                autocomplete="off"
                spellcheck="false"
                [value]="form().filter"
                (input)="patch({ filter: $any($event.target).value })"
              />
            </rg-field>
          </div>
          <div class="rg-checks">
            <div class="form-check">
              <input
                class="form-check-input"
                type="checkbox"
                id="sub-concurrent"
                [checked]="form().concurrent"
                (change)="patch({ concurrent: $any($event.target).checked })"
              />
              <label class="form-check-label" for="sub-concurrent" i18n="@@subs.concurrent"
                >Concurrent (several workers, order kept per document)</label
              >
            </div>
          </div>
          @if (form().concurrent) {
            <rg-field>
              <label rgLabel i18n="@@subs.partitions">Partitions (1–256)</label>
              <input
                rgControl
                type="number"
                name="partitions"
                min="1"
                max="256"
                [value]="form().partitions"
                (input)="patch({ partitions: +$any($event.target).value })"
              />
              @if (submitted() && partitionsError()) {
                <rg-error>{{ partitionsError() }}</rg-error>
              }
            </rg-field>
          }
          @if (createError(); as e) {
            <rg-error-panel class="d-block mb-3" [error]="e" />
          }
          <div class="rg-actions">
            <button class="btn btn-primary" type="submit" [disabled]="busy()">
              <rg-icon name="check" /><span i18n="@@subs.submit">Create</span>
            </button>
            <button
              class="btn btn-ghost"
              type="button"
              (click)="creating.set(false)"
              i18n="@@subs.cancel"
            >
              Cancel
            </button>
          </div>
        </form>
      }

      <div class="rg-ix-layout" [class.rg-has-detail]="!!selected()">
        <section class="rg-panel rg-embed" aria-labelledby="sub-list">
          <div class="rg-panel-head">
            <h2 id="sub-list">
              <rg-icon name="history" [size]="20" /><span i18n="@@subs.list"
                >Data subscriptions</span
              >
            </h2>
            @if (list.hasValue()) {
              <span class="rg-count" aria-hidden="true">{{ list.value().length }}</span>
            }
          </div>
          <rg-skeleton [loading]="list.isLoading()">
            @if (list.error(); as e) {
              <rg-error-panel [error]="e" (retry)="list.reload()" />
            } @else if (list.value()?.length === 0) {
              <rg-empty-state
                icon="history"
                i18n-heading="@@subs.empty"
                heading="No subscriptions"
                i18n-message="@@subs.emptyMessage"
                message="A subscription keeps a durable position in the changes of a collection, a database or the cluster; workers consume it through a driver and acknowledge each batch."
              />
            } @else if (rows(); as r) {
              <rg-data-grid
                [columns]="columns"
                [rows]="r"
                [height]="fitGrid(r.length, 240)"
                i18n-label="@@subs.gridLabel"
                label="Subscriptions"
                (rowActivate)="selected.set($event.name)"
              />
            }
          </rg-skeleton>
        </section>

        @if (detail(); as d) {
          <section class="rg-panel rg-glide" aria-labelledby="sub-detail">
            <div class="rg-panel-head">
              <h2 id="sub-detail">
                <rg-icon name="history" [size]="20" /><span i18n="@@subs.detail"
                  >Subscription {{ d.name }}</span
                >
              </h2>
            </div>
            <rg-code-block language="JSON" [code]="d | json" />
            <div class="rg-actions mt-3">
              @if (canManage()) {
                <button class="btn btn-outline-danger" type="button" (click)="remove(d.name)">
                  <rg-icon name="delete" /><span i18n="@@subs.delete">Delete subscription</span>
                </button>
              }
              <button
                class="btn btn-ghost"
                type="button"
                (click)="selected.set(null)"
                i18n="@@subs.close"
              >
                Close
              </button>
            </div>
          </section>
        }
      </div>
    </div>
  `,
})
export class SubscriptionsPage {
  protected readonly fitGrid = fitGrid;
  private readonly api = inject(ApiClient);
  private readonly dialog = inject(Dialogs);
  private readonly notify = inject(NotificationService);
  private readonly perms = inject(PermissionsService);

  protected readonly list = resource({
    loader: async () => (await this.api.get('/api/v1/subscriptions')).subscriptions,
  });
  protected readonly rows = computed(() =>
    this.list.hasValue() ? this.list.value().map((s) => toRow(s, Date.now())) : undefined,
  );
  protected readonly canManage = computed(() => this.perms.can('subscription_manage'));

  protected readonly columns: GridColumn<SubscriptionRow>[] = [
    { key: 'name', header: $localize`:@@subs.colName:Name` },
    { key: 'scope', header: $localize`:@@subs.colScope:Scope` },
    { key: 'filter', header: $localize`:@@subs.colFilter:Filter` },
    { key: 'mode', header: $localize`:@@subs.colMode:Mode`, width: '150px' },
    { key: 'behind', header: $localize`:@@subs.colBehind:Behind by`, width: '140px' },
    { key: 'created', header: $localize`:@@subs.colCreated:Created`, width: '230px' },
  ];

  protected readonly selected = signal<string | null>(null);
  protected readonly detail = computed(() =>
    this.list.hasValue() ? this.list.value().find((s) => s.name === this.selected()) : undefined,
  );

  protected readonly creating = signal(false);
  protected readonly form = signal<SubscriptionForm>(EMPTY);
  protected readonly submitted = signal(false);
  protected readonly busy = signal(false);
  protected readonly createError = signal<ApiError | null>(null);
  protected readonly nameError = computed(() => {
    const n = new TextEncoder().encode(this.form().name.trim()).length;
    return n >= 1 && n <= 128 ? '' : $localize`:@@subs.nameInvalid:Enter a name of 1 to 128 bytes.`;
  });
  protected readonly collectionError = computed(() =>
    this.form().collection.trim() && !this.form().database.trim()
      ? $localize`:@@subs.collectionNeedsDatabase:A collection needs its database.`
      : '',
  );
  protected readonly partitionsError = computed(() => {
    const p = this.form().partitions;
    return !this.form().concurrent || (Number.isInteger(p) && p >= 1 && p <= 256)
      ? ''
      : $localize`:@@subs.partitionsInvalid:Enter a whole number from 1 to 256.`;
  });

  protected patch(p: Partial<SubscriptionForm>): void {
    this.form.update((f) => ({ ...f, ...p }));
  }

  protected openCreate(): void {
    this.form.set(EMPTY);
    this.submitted.set(false);
    this.createError.set(null);
    this.creating.set(true);
  }

  protected async create(): Promise<void> {
    this.submitted.set(true);
    if (this.nameError() || this.collectionError() || this.partitionsError()) return;
    const f = this.form();
    this.busy.set(true);
    this.createError.set(null);
    try {
      await this.api.request('post', '/api/v1/subscriptions', {
        body: {
          name: f.name.trim(),
          database: f.database.trim() || null,
          collection: f.collection.trim() || null,
          filter: f.filter.trim() || null,
          ...(f.concurrent ? { mode: 'concurrent' as const, partitions: f.partitions } : {}),
        },
      });
      this.creating.set(false);
      void this.notify.announce(
        $localize`:@@subs.created:Subscription ${f.name.trim()}:name: created.`,
      );
      this.list.reload();
    } catch (e) {
      this.createError.set(ApiError.from(e));
    } finally {
      this.busy.set(false);
    }
  }

  protected async remove(name: string): Promise<void> {
    const ok = await confirm(this.dialog, {
      title: $localize`:@@subs.deleteTitle:Delete subscription ${name}:name:?`,
      message: $localize`:@@subs.deleteMessage:Its position is lost: workers consuming it are disconnected, and a subscription created again with this name starts from now.`,
      confirmLabel: $localize`:@@subs.deleteConfirm:Delete`,
      typedConfirmation: name,
    });
    if (!ok) return;
    try {
      await this.api.request('delete', '/api/v1/subscriptions/{name}', { path: { name } });
      this.selected.set(null);
      void this.notify.announce($localize`:@@subs.deleted:Subscription ${name}:name: deleted.`);
    } catch (e) {
      this.notify.toast(ApiError.from(e).message);
    }
    this.list.reload();
  }
}
