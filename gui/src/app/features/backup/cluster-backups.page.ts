import { DatePipe } from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  computed,
  inject,
  resource,
  signal,
} from '@angular/core';
import { FormControl, ReactiveFormsModule, Validators } from '@angular/forms';
import { ApiClient } from '../../api/api-client';
import type { components } from '../../api/schema';
import { EmptyState } from '../../shared/empty-state';
import { ErrorPanel } from '../../shared/error-panel';
import { FIELD } from '../../shared/field';
import { Bytes } from '../../shared/format';
import { Icon } from '../../shared/icon';
import { Skeleton } from '../../shared/skeleton';
import { StatusBadge } from '../../shared/status-badge';
import { Mutation } from '../security/common';
import { BackupNav, destinationSuggestions, LONG_OP_MS } from './common';

type Backup = components['schemas']['BackupJson'];
type Job = components['schemas']['BackupJobResponse'];

/** How often a running job is read. */
const POLL_MS = 1000;

/** A job that has not ended yet. */
export function jobRunning(j: Job | null): boolean {
  return j !== null && (j.state === 'pending' || j.state === 'running');
}

/** Default name of a restored database: never the source name, which is usually taken. */
export function restoredName(name: string): string {
  return `${name}_restored`;
}

/**
 * Cluster backups (M13b, PD-757/758/761; angular-gui.md S22/S23): a backup of the cluster's
 * databases is a durable job any node finishes; the page starts one (full, or incremental on
 * a listed backup), follows its progress, lists the cluster backups at a destination, verifies
 * them and restores one under new database names (another job; the restored databases appear
 * only once all of their data is in). Cluster mode only: a single node answers RGN-2009.
 */
@Component({
  selector: 'rg-cluster-backups-page',
  imports: [
    ...FIELD,
    Bytes,
    DatePipe,
    ReactiveFormsModule,
    EmptyState,
    ErrorPanel,
    Icon,
    Skeleton,
    StatusBadge,
    BackupNav,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  styleUrl: '../security/page.scss',
  template: `
    <header class="rg-page-header rg-hero">
      <div class="rg-hero-title">
        <span class="rg-page-icon"><rg-icon name="backup" /></span>
        <h1 i18n="@@clusterBackups.heading">Cluster backups</h1>
      </div>
    </header>
    <rg-backup-nav />

    <p class="hint" i18n="@@clusterBackups.intro">
      Back up the databases of the whole cluster while it keeps serving, consistent at one point in
      time. Users, roles and settings are not included. A backup runs as a job that another node
      finishes if this one stops. Restoring creates the databases under new names; they appear only
      once all of their data is in. Available in cluster mode only.
    </p>

    @if (mutation.error(); as e) {
      <rg-error-panel [error]="e" />
    }
    @if (note(); as n) {
      <p class="rg-note" role="status">{{ n }}</p>
    }

    <section class="panel wide rg-panel" aria-labelledby="cb-heading">
      <h2 id="cb-heading" i18n="@@clusterBackups.formHeading">Back up the cluster</h2>
      <form class="inline-form" (submit)="$event.preventDefault(); show()">
        <rg-field>
          <label rgLabel i18n="@@backups.destinationLabel">Backup destination</label>
          <input rgControl [formControl]="dest" list="rg-cb-suggestions" autocomplete="off" />
          <datalist id="rg-cb-suggestions">
            @for (s of suggestions.value() ?? []; track s) {
              <option [value]="s"></option>
            }
          </datalist>
          <rg-hint i18n="@@clusterBackups.destinationHint"
            >A path every node reaches the same way (a shared mount), or an s3:// URL.</rg-hint
          >
        </rg-field>
        <fieldset>
          <legend class="form-label" i18n="@@clusterBackups.scope">
            Databases (none chosen: all of them)
          </legend>
          @for (name of databases.value() ?? []; track name) {
            <label class="form-check">
              <input
                class="form-check-input"
                type="checkbox"
                [checked]="chosen().includes(name)"
                (change)="toggle(name)"
              />
              {{ name }}
            </label>
          }
        </fieldset>
        <rg-field>
          <label rgLabel i18n="@@clusterBackups.base">Type</label>
          <select rgControl [formControl]="base">
            <option value="" i18n="@@clusterBackups.full">Full backup</option>
            @for (b of clusterBackups(); track b.backupId) {
              <option [value]="b.backupId" i18n="@@clusterBackups.incrementalOn">
                Changes since {{ b.backupId }}
              </option>
            }
          </select>
        </rg-field>
        <button class="btn btn-glass" type="submit" i18n="@@clusterBackups.show">
          Show cluster backups
        </button>
        <button
          class="btn btn-primary"
          type="button"
          [disabled]="mutation.busy() || running()"
          (click)="start()"
          i18n="@@clusterBackups.start"
        >
          Start backup
        </button>
      </form>
    </section>

    @if (job(); as j) {
      <section class="panel wide rg-panel" aria-labelledby="cb-job-heading">
        <h2 id="cb-job-heading" i18n="@@clusterBackups.jobHeading">Job</h2>
        <p>
          <rg-status-badge [status]="badge(j)" [label]="j.state" />
          <code>{{ j.jobId }}</code> · {{ j.kind }}
          @if (j.backupId) {
            · <code>{{ j.backupId }}</code>
          }
        </p>
        <progress
          max="10000"
          [value]="j.progress"
          i18n-aria-label="@@clusterBackups.progress"
          aria-label="Progress"
        ></progress>
        @if (j.error) {
          <p class="rg-note">{{ j.error }}</p>
        }
      </section>
    }

    @if (restoring(); as b) {
      <section class="panel wide rg-panel" aria-labelledby="cb-restore-heading">
        <h2 id="cb-restore-heading" i18n="@@clusterBackups.restoreHeading">
          Restore {{ b.backupId }}
        </h2>
        <p class="hint" i18n="@@clusterBackups.restoreHint">
          Each database is restored under the name below. A name that exists receives the
          collections, which must not exist there yet.
        </p>
        <form class="inline-form" (submit)="$event.preventDefault(); runRestore(b)">
          @for (name of b.databases ?? []; track name) {
            <rg-field>
              <label rgLabel i18n="@@clusterBackups.restoreAs">Restore {{ name }} as</label>
              <input
                rgControl
                [value]="targets()[name] ?? ''"
                (input)="setTarget(name, $any($event.target).value)"
              />
            </rg-field>
          }
          <button
            class="btn btn-primary"
            type="submit"
            [disabled]="mutation.busy() || running()"
            i18n="@@clusterBackups.restoreStart"
          >
            Start restore
          </button>
          <button
            class="btn btn-ghost"
            type="button"
            (click)="restoring.set(null)"
            i18n="@@clusterBackups.restoreCancel"
          >
            Cancel
          </button>
        </form>
      </section>
    }

    @if (destination()) {
      <rg-skeleton [loading]="backups.isLoading()">
        @if (backups.error(); as e) {
          <rg-error-panel [error]="e" (retry)="backups.reload()" />
        } @else if (clusterBackups().length === 0) {
          <rg-empty-state
            class="rg-panel"
            icon="backup"
            i18n-heading="@@clusterBackups.empty"
            heading="No cluster backups at this destination"
            i18n-message="@@clusterBackups.emptyMessage"
            message="Start a backup to write the first one here."
          />
        } @else {
          <div class="rg-table">
            <table class="table table-hover">
              <caption class="cdk-visually-hidden" i18n="@@clusterBackups.caption">
                Cluster backups
              </caption>
              <thead>
                <tr>
                  <th scope="col" i18n="@@clusterBackups.colId">Backup id</th>
                  <th scope="col" i18n="@@clusterBackups.colCreated">Taken at</th>
                  <th scope="col" i18n="@@clusterBackups.colType">Type</th>
                  <th scope="col" i18n="@@clusterBackups.colDatabases">Databases</th>
                  <th scope="col" i18n="@@clusterBackups.colSize">Size</th>
                  <th scope="col" i18n="@@clusterBackups.colActions">Actions</th>
                </tr>
              </thead>
              <tbody>
                @for (b of clusterBackups(); track b.backupId) {
                  <tr>
                    <th scope="row">
                      <code>{{ b.backupId }}</code>
                    </th>
                    <td>
                      <span [title]="b.createdAtUnixMs | date: 'yyyy-MM-dd HH:mm:ss' : 'UTC'">{{
                        b.createdAtUnixMs | date: 'medium'
                      }}</span>
                    </td>
                    <td>
                      @if (b.chain === 'incremental') {
                        <span i18n="@@clusterBackups.typeIncremental"
                          >Changes since {{ b.previousBackupId }}</span
                        >
                      } @else {
                        <span i18n="@@clusterBackups.typeFull">Full</span>
                      }
                    </td>
                    <td>{{ (b.databases ?? []).join(', ') }}</td>
                    <td><rg-bytes [value]="b.totalBytes" /></td>
                    <td>
                      <div class="row-actions">
                        <button
                          class="btn btn-ghost btn-sm"
                          type="button"
                          [disabled]="mutation.busy()"
                          (click)="verify(b)"
                          i18n="@@backups.verifyDeep"
                        >
                          Deep verify
                        </button>
                        <button
                          class="btn btn-ghost btn-sm"
                          type="button"
                          [disabled]="mutation.busy() || running()"
                          (click)="openRestore(b)"
                          [attr.aria-label]="restoreLabel(b)"
                          i18n="@@clusterBackups.restore"
                        >
                          Restore…
                        </button>
                      </div>
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
        }
        @for (u of backups.value()?.unreadable ?? []; track u.backupId) {
          <p class="rg-note">
            <rg-status-badge status="error" i18n-label="@@backups.unreadable" label="Unreadable" />
            <code>{{ u.backupId }}</code>: {{ u.error.message }} (RGN-{{ u.error.code }})
          </p>
        }
      </rg-skeleton>
    }
  `,
})
export class ClusterBackupsPage {
  private readonly api = inject(ApiClient);
  protected readonly mutation = new Mutation();
  protected readonly dest = new FormControl('', {
    nonNullable: true,
    validators: [Validators.required],
  });
  protected readonly base = new FormControl('', { nonNullable: true });
  protected readonly destination = signal<string | undefined>(undefined);
  protected readonly chosen = signal<string[]>([]);
  protected readonly job = signal<Job | null>(null);
  protected readonly running = computed(() => jobRunning(this.job()));
  protected readonly note = signal<string | null>(null);
  protected readonly restoring = signal<Backup | null>(null);
  protected readonly targets = signal<Record<string, string>>({});
  private destroyed = false;

  constructor() {
    inject(DestroyRef).onDestroy(() => (this.destroyed = true));
  }

  protected readonly suggestions = resource({
    loader: async () => {
      const out = await destinationSuggestions(this.api);
      if (out.length && !this.dest.value) this.dest.setValue(out[0]);
      return out;
    },
  });

  /** User databases (names starting with `_` are internal and never backed up). */
  protected readonly databases = resource({
    loader: async () => {
      const { databases } = await this.api.get('/api/v1/databases');
      return databases.map((d) => d.name).filter((n) => !n.startsWith('_'));
    },
  });

  protected readonly backups = resource({
    params: () => this.destination(),
    loader: ({ params: destination }) =>
      this.api.get('/api/v1/backups', { query: { destination } }),
  });

  protected readonly clusterBackups = computed(() =>
    (this.backups.value()?.backups ?? []).filter((b) => b.kind === 'cluster'),
  );

  protected badge(j: Job): 'ok' | 'error' | 'info' {
    if (j.state === 'succeeded') return 'ok';
    return j.state === 'failed' || j.state === 'cancelled' ? 'error' : 'info';
  }

  protected toggle(name: string): void {
    this.chosen.update((c) => (c.includes(name) ? c.filter((n) => n !== name) : [...c, name]));
  }

  protected restoreLabel(b: Backup): string {
    return $localize`:@@clusterBackups.restoreLabel:Restore cluster backup ${b.backupId}:id:`;
  }

  protected show(): void {
    const d = this.dest.value.trim();
    if (!d) return;
    if (d === this.destination()) this.backups.reload();
    else this.destination.set(d);
  }

  protected async start(): Promise<void> {
    const destination = this.dest.value.trim();
    if (!destination) {
      this.dest.markAsTouched();
      return;
    }
    this.note.set(null);
    await this.mutation.run(
      async () => {
        const started = await this.api.request('post', '/api/v1/cluster-backups', {
          body: {
            destination,
            databases: this.chosen(),
            incrementalFrom: this.base.value || undefined,
          },
        });
        if (destination !== this.destination()) this.destination.set(destination);
        void this.follow(started.jobId);
      },
      $localize`:@@clusterBackups.started:Cluster backup started.`,
    );
  }

  protected openRestore(b: Backup): void {
    this.note.set(null);
    this.targets.set(
      Object.fromEntries((b.databases ?? []).map((name) => [name, restoredName(name)])),
    );
    this.restoring.set(b);
  }

  protected setTarget(name: string, value: string): void {
    this.targets.update((t) => ({ ...t, [name]: value }));
  }

  protected async runRestore(b: Backup): Promise<void> {
    const destination = this.destination();
    if (!destination) return;
    const rename = Object.fromEntries(
      Object.entries(this.targets())
        .map(([from, to]) => [from, to.trim()])
        .filter(([from, to]) => to && to !== from),
    );
    await this.mutation.run(
      async () => {
        const started = await this.api.request('post', '/api/v1/cluster-restores', {
          body: { destination, backupId: b.backupId, rename },
        });
        this.restoring.set(null);
        void this.follow(started.jobId);
      },
      $localize`:@@clusterBackups.restoreStarted:Cluster restore started.`,
    );
  }

  protected async verify(b: Backup): Promise<void> {
    const destination = this.destination();
    if (!destination) return;
    this.note.set(null);
    await this.mutation.run(
      async () => {
        const r = await this.api.request('post', '/api/v1/backups/{backup_id}/verify', {
          path: { backup_id: b.backupId },
          body: { destination, deep: true },
          timeoutMs: LONG_OP_MS,
        });
        this.note.set(
          $localize`:@@clusterBackups.verified:${b.backupId}:id: is intact: ${r.filesChecked}:files: files checked.`,
        );
      },
      $localize`:@@clusterBackups.verifiedToast:Backup verified.`,
    );
  }

  /** Reads the job every second until it ends; then the listing shows what it wrote. */
  private async follow(jobId: string): Promise<void> {
    for (;;) {
      if (this.destroyed) return;
      let j: Job;
      try {
        j = await this.api.get('/api/v1/backup-jobs/{job_id}', { path: { job_id: jobId } });
      } catch (e) {
        this.mutation.error.set(e);
        return;
      }
      this.job.set(j);
      if (!jobRunning(j)) {
        if (j.kind === 'cluster_backup') this.backups.reload();
        return;
      }
      await new Promise((r) => setTimeout(r, POLL_MS));
    }
  }
}
