import { JsonPipe } from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  computed,
  DestroyRef,
  effect,
  inject,
  input,
  resource,
  signal,
  untracked,
} from '@angular/core';
import { Router, RouterLink, RouterLinkActive } from '@angular/router';
import { ApiClient } from '../../api/api-client';
import { ApiError } from '../../api/api-error';
import { CodeBlock } from '../../shared/code-block';
import { DataGrid, GridColumn } from '../../shared/data-grid';
import { EmptyState } from '../../shared/empty-state';
import { ErrorPanel } from '../../shared/error-panel';
import { FIELD } from '../../shared/field';
import { Icon } from '../../shared/icon';
import { Skeleton } from '../../shared/skeleton';
import { Status, StatusBadge } from '../../shared/status-badge';
import { fitGrid } from '../data/documents.page';
import { ChangeEvent, watchChanges, WEB_SOCKET } from './change-socket';

/** Events kept on screen (angular-gui.md S13); older ones are dropped. */
export const MAX_EVENTS = 1000;

type State = 'idle' | 'connecting' | 'live' | 'paused' | 'error';

interface Row {
  time: string;
  op: string;
  key: string;
  change: string;
  event: ChangeEvent;
}

function toRow(e: ChangeEvent): Row {
  const u = e.updateDescription;
  let change = '';
  if (u) {
    const removed = u.removed.length ? ` −${u.removed.join(', −')}` : '';
    change = JSON.stringify(u.updated) + removed;
  } else if (e.fullDocument) change = JSON.stringify(e.fullDocument);
  return {
    // The commit timestamp's wall clock, to the millisecond.
    time: new Date(Number(BigInt(e.commitTs.wallNs) / 1_000_000n)).toISOString(),
    op: e.reason === 'user' ? e.op : `${e.op} (${e.reason})`,
    key: JSON.stringify(e.key),
    change,
    event: e,
  };
}

/** Second-level navigation of the change-stream group (S13). */
@Component({
  selector: 'rg-changes-nav',
  imports: [Icon, RouterLink, RouterLinkActive],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <nav
      class="nav nav-tabs rg-subnav"
      i18n-aria-label="@@changes.nav"
      aria-label="Change stream sections"
    >
      <a
        class="nav-link"
        routerLink="/changes"
        routerLinkActive="active"
        [routerLinkActiveOptions]="{ exact: true }"
        ariaCurrentWhenActive="page"
        ><rg-icon name="swap" /><span i18n="@@changes.navLive">Live changes</span></a
      >
      <a
        class="nav-link"
        routerLink="/changes/subscriptions"
        routerLinkActive="active"
        ariaCurrentWhenActive="page"
        ><rg-icon name="history" /><span i18n="@@changes.navSubscriptions">Subscriptions</span></a
      >
    </nav>
  `,
})
export class ChangesNav {}

/**
 * S13 live change viewer (angular-gui.md §4; R1 scope PD-357): the committed changes of one
 * collection as they happen, over the WebSocket of protocol.md §4.1. Pause closes the stream
 * and keeps its resume token; Resume opens a new one after that token, so nothing committed
 * meanwhile is missed. `db` and `coll` come from the URL (deep links).
 */
@Component({
  selector: 'rg-changes-page',
  imports: [
    ...FIELD,
    JsonPipe,
    RouterLink,
    ChangesNav,
    CodeBlock,
    DataGrid,
    EmptyState,
    ErrorPanel,
    Icon,
    Skeleton,
    StatusBadge,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <header class="rg-page-header">
      <div class="rg-title">
        <span class="rg-title-icon"><rg-icon name="swap" [size]="22" /></span>
        <h1 i18n="@@changes.heading">Change streams</h1>
      </div>
    </header>
    <rg-changes-nav />

    <rg-skeleton [loading]="databases.isLoading()" [lines]="2">
      @if (databases.error(); as e) {
        <rg-error-panel [error]="e" (retry)="databases.reload()" />
      } @else if (databases.value()?.length === 0) {
        <rg-empty-state
          class="rg-panel rg-empty-card rg-glide"
          icon="swap"
          i18n-heading="@@changes.noDatabases"
          heading="No databases yet"
          i18n-message="@@changes.noDatabasesMessage"
          message="Changes belong to collections. Create a database and a collection first."
        >
          <a class="btn btn-primary" routerLink="/data" i18n="@@changes.createDatabase"
            >Create a database</a
          >
        </rg-empty-state>
      } @else {
        <div class="rg-stack rg-stagger">
          <form class="rg-panel rg-scope" (submit)="$event.preventDefault(); start()" novalidate>
            <rg-field>
              <label rgLabel i18n="@@changes.database">Database</label>
              <select rgControl (change)="select($any($event.target).value)">
                @for (d of databases.value(); track d) {
                  <option [value]="d" [selected]="d === selectedDb()">{{ d }}</option>
                }
              </select>
            </rg-field>
            @if (collections.hasValue() && collections.value().length) {
              <rg-field>
                <label rgLabel i18n="@@changes.collection">Collection</label>
                <select rgControl (change)="select(selectedDb(), $any($event.target).value)">
                  @for (c of collections.value(); track c) {
                    <option [value]="c" [selected]="c === selectedColl()">{{ c }}</option>
                  }
                </select>
              </rg-field>
            }
            <rg-field class="flex-grow-1">
              <label rgLabel i18n="@@changes.filter">Filter (optional RGQL expression)</label>
              <input
                rgControl
                class="rg-mono"
                name="filter"
                autocomplete="off"
                spellcheck="false"
                placeholder="op = 'update'"
                [value]="filter()"
                (input)="filter.set($any($event.target).value)"
              />
            </rg-field>
            <div class="form-check">
              <input
                class="form-check-input"
                type="checkbox"
                id="ch-full"
                [checked]="fullDocument()"
                (change)="fullDocument.set($any($event.target).checked)"
              />
              <label class="form-check-label" for="ch-full" i18n="@@changes.fullDocument"
                >Include documents</label
              >
            </div>
            @if (selectedColl()) {
              <div class="rg-actions">
                <button class="btn btn-primary" type="submit">
                  <rg-icon name="play" /><span i18n="@@changes.start">Watch from now</span>
                </button>
                @if (state() === 'live' || state() === 'connecting') {
                  <button class="btn btn-glass" type="button" (click)="pause()">
                    <span i18n="@@changes.pause">Pause</span>
                  </button>
                }
                @if (state() === 'paused' || (state() === 'error' && token())) {
                  <button class="btn btn-glass" type="button" (click)="resume()">
                    <rg-icon name="play" /><span i18n="@@changes.resume">Resume</span>
                  </button>
                }
              </div>
            }
          </form>

          @if (collections.error(); as e) {
            <rg-error-panel [error]="e" (retry)="collections.reload()" />
          } @else if (collections.value()?.length === 0) {
            <rg-empty-state
              class="rg-panel rg-empty-card rg-glide"
              icon="folder"
              i18n-heading="@@changes.noCollections"
              heading="No collections in this database"
              i18n-message="@@changes.noCollectionsMessage"
              message="Create a collection to watch its changes."
            />
          }

          @if (error(); as e) {
            <rg-error-panel [error]="e" />
          }

          @if (selectedColl()) {
            <div class="rg-ix-layout" [class.rg-has-detail]="!!selected()">
              <section class="rg-panel rg-embed" aria-labelledby="ch-list">
                <div class="rg-panel-head">
                  <h2 id="ch-list">
                    <rg-icon name="swap" [size]="20" /><span i18n="@@changes.list"
                      >Changes of {{ selectedColl() }}</span
                    >
                  </h2>
                  <span role="status"
                    ><rg-status-badge [status]="badge().status" [label]="badge().label"
                  /></span>
                  <span class="rg-count" aria-hidden="true">{{ rows().length }}</span>
                </div>
                @if (rows().length === 0) {
                  <rg-empty-state
                    icon="swap"
                    i18n-heading="@@changes.empty"
                    heading="No changes yet"
                    i18n-message="@@changes.emptyMessage"
                    message="Start watching, then insert, update or delete a document of this collection. Changes appear a few seconds after their commit."
                  />
                } @else {
                  <rg-data-grid
                    [columns]="columns"
                    [rows]="rows()"
                    [height]="fitGrid(rows().length, 480)"
                    i18n-label="@@changes.gridLabel"
                    label="Changes, newest first"
                    (rowActivate)="selected.set($event.event)"
                  />
                }
              </section>

              @if (selected(); as e) {
                <section class="rg-panel rg-glide" aria-labelledby="ch-detail">
                  <div class="rg-panel-head">
                    <h2 id="ch-detail">
                      <rg-icon name="document" [size]="20" /><span i18n="@@changes.detail"
                        >Change event</span
                      >
                    </h2>
                  </div>
                  <rg-code-block language="JSON" [code]="e | json" />
                  <div class="rg-actions mt-3">
                    <button
                      class="btn btn-ghost"
                      type="button"
                      (click)="selected.set(null)"
                      i18n="@@changes.close"
                    >
                      Close
                    </button>
                  </div>
                </section>
              }
            </div>
          }
        </div>
      }
    </rg-skeleton>
  `,
})
export class ChangesPage {
  protected readonly fitGrid = fitGrid;
  private readonly api = inject(ApiClient);
  private readonly router = inject(Router);
  private readonly open = inject(WEB_SOCKET);

  /** Query parameters (withComponentInputBinding). */
  readonly db = input<string>();
  readonly coll = input<string>();

  protected readonly databases = resource({
    loader: async () => (await this.api.get('/api/v1/databases')).databases.map((d) => d.name),
  });
  protected readonly selectedDb = computed(
    () => this.db() || (this.databases.hasValue() && this.databases.value()[0]) || '',
  );
  protected readonly collections = resource({
    params: () => this.selectedDb() || undefined,
    loader: async ({ params: db }) =>
      (await this.api.get('/api/v1/databases/{db}/collections', { path: { db } })).collections.map(
        (c) => c.name,
      ),
  });
  protected readonly selectedColl = computed(
    () => this.coll() || (this.collections.hasValue() && this.collections.value()[0]) || '',
  );

  protected readonly filter = signal('');
  protected readonly fullDocument = signal(false);
  protected readonly state = signal<State>('idle');
  protected readonly error = signal<ApiError | null>(null);
  protected readonly rows = signal<Row[]>([]);
  protected readonly selected = signal<ChangeEvent | null>(null);
  /** Where a resumed stream continues; `null`: nothing received yet. */
  protected readonly token = signal<string | null>(null);
  private stop: (() => void) | null = null;

  protected readonly badge = computed<{ status: Status; label: string }>(() => {
    switch (this.state()) {
      case 'connecting':
        return { status: 'info', label: $localize`:@@changes.stateConnecting:Connecting…` };
      case 'live':
        return { status: 'ok', label: $localize`:@@changes.stateLive:Live` };
      case 'paused':
        return { status: 'warn', label: $localize`:@@changes.statePaused:Paused` };
      case 'error':
        return { status: 'error', label: $localize`:@@changes.stateError:Stopped` };
      default:
        return { status: 'neutral', label: $localize`:@@changes.stateIdle:Not watching` };
    }
  });

  protected readonly columns: GridColumn<Row>[] = [
    { key: 'time', header: $localize`:@@changes.colTime:Committed`, width: '230px' },
    { key: 'op', header: $localize`:@@changes.colOp:Operation`, width: '130px' },
    { key: 'key', header: $localize`:@@changes.colKey:Document id`, width: 'minmax(140px, 1fr)' },
    { key: 'change', header: $localize`:@@changes.colChange:Change`, width: 'minmax(200px, 3fr)' },
  ];

  constructor() {
    // Another collection is another stream: the one of the previous scope ends.
    effect(() => {
      this.selectedDb();
      this.selectedColl();
      untracked(() => this.reset());
    });
    inject(DestroyRef).onDestroy(() => this.stop?.());
  }

  protected select(db: string, coll?: string): void {
    void this.router.navigate([], { queryParams: { db, coll: coll ?? null }, replaceUrl: true });
  }

  private reset(): void {
    this.stop?.();
    this.stop = null;
    this.state.set('idle');
    this.error.set(null);
    this.rows.set([]);
    this.selected.set(null);
    this.token.set(null);
  }

  /** A new stream from now (also applies a changed filter). */
  protected start(): void {
    this.reset();
    this.connect();
  }

  protected pause(): void {
    this.stop?.();
    this.stop = null;
    this.state.set('paused');
  }

  /** Continues after the last change or checkpoint received, or from now without one. */
  protected resume(): void {
    this.error.set(null);
    this.connect();
  }

  private connect(): void {
    this.stop?.();
    this.state.set('connecting');
    this.stop = watchChanges(
      this.open,
      `changes:${this.selectedDb()}.${this.selectedColl()}`,
      {
        filter: this.filter().trim() || null,
        fullDocument: this.fullDocument(),
        resumeToken: this.token(),
      },
      {
        subscribed: () => this.state.set('live'),
        event: (e) => this.rows.update((r) => [toRow(e), ...r].slice(0, MAX_EVENTS)),
        token: (t) => this.token.set(t),
        failed: (e) => {
          this.stop = null;
          this.error.set(e);
          this.state.set('error');
        },
      },
    );
  }
}
