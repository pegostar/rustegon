import { DatePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, inject, resource } from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule, Validators } from '@angular/forms';
import { ApiClient } from '../../api/api-client';
import type { components } from '../../api/schema';
import { confirm } from '../../shared/confirm-dialog';
import { Dialogs } from '../../shared/dialog';
import { EmptyState } from '../../shared/empty-state';
import { ErrorPanel } from '../../shared/error-panel';
import { FIELD } from '../../shared/field';
import { Icon } from '../../shared/icon';
import { Skeleton } from '../../shared/skeleton';
import { Mutation } from '../security/common';
import { BackupNav, destinationSuggestions } from './common';

type Schedule = components['schemas']['BackupScheduleJson'];

/** Common cron expressions offered while typing (UTC). */
export const CRON_PRESETS: readonly { cron: string; label: string }[] = [
  { cron: '0 2 * * *', label: $localize`:@@schedules.presetDaily:Every day at 02:00` },
  { cron: '0 2 * * SUN', label: $localize`:@@schedules.presetWeekly:Every Sunday at 02:00` },
  { cron: '0 * * * *', label: $localize`:@@schedules.presetHourly:Every hour` },
  {
    cron: '0 3 1 * *',
    label: $localize`:@@schedules.presetMonthly:First day of the month at 03:00`,
  },
];

/** Five whitespace-separated fields; the server checks the rest (RGN-1001). */
export function cronShapeOk(text: string): boolean {
  return text.trim().split(/\s+/).length === 5;
}

/** `a, b ,,c` → `['a', 'b', 'c']`. */
export function databaseList(text: string): string[] {
  return text
    .split(',')
    .map((d) => d.trim())
    .filter((d) => d !== '');
}

const cronValidator = (c: { value: string }) =>
  !c.value || cronShapeOk(c.value) ? null : { cron: true };

/**
 * Backup schedules (M13b, PD-765; backup-restore.md §6, FR-BKP-006): the nodes fire each
 * schedule at its cron times (UTC), apply its retention first and record the outcome. A
 * single node takes node backups (no incremental cron); a cluster starts cluster backup jobs.
 */
@Component({
  selector: 'rg-schedules-page',
  imports: [
    ...FIELD,
    DatePipe,
    ReactiveFormsModule,
    EmptyState,
    ErrorPanel,
    Icon,
    Skeleton,
    BackupNav,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  styleUrl: '../security/page.scss',
  template: `
    <header class="rg-page-header rg-hero">
      <div class="rg-hero-title">
        <span class="rg-page-icon"><rg-icon name="backup" /></span>
        <h1 i18n="@@schedules.heading">Backup schedules</h1>
      </div>
    </header>
    <rg-backup-nav />

    <p class="hint" i18n="@@schedules.intro">
      A schedule takes backups at its cron times, in UTC. Before each backup it deletes the backups
      at its destination that are older than the retention, never the newest one. A single node
      takes node backups; a cluster takes cluster backups, full or incremental.
    </p>

    @if (mutation.error(); as e) {
      <rg-error-panel [error]="e" />
    }

    <section class="panel wide rg-panel" aria-labelledby="sch-heading">
      <h2 id="sch-heading" i18n="@@schedules.formHeading">New schedule</h2>
      <form class="inline-form" [formGroup]="form" (submit)="$event.preventDefault(); create()">
        <rg-field>
          <label rgLabel i18n="@@schedules.name">Name</label>
          <input rgControl formControlName="name" autocomplete="off" />
        </rg-field>
        <rg-field>
          <label rgLabel i18n="@@backups.destinationLabel">Backup destination</label>
          <input
            rgControl
            formControlName="destination"
            list="rg-sch-suggestions"
            autocomplete="off"
          />
          <datalist id="rg-sch-suggestions">
            @for (s of suggestions.value() ?? []; track s) {
              <option [value]="s"></option>
            }
          </datalist>
          <rg-hint i18n="@@schedules.destinationHint"
            >One schedule per destination: its retention owns what is there.</rg-hint
          >
        </rg-field>
        <rg-field>
          <label rgLabel i18n="@@schedules.full">Full backups (cron)</label>
          <input rgControl formControlName="fullCron" list="rg-sch-cron" autocomplete="off" />
          <rg-hint i18n="@@schedules.cronHint"
            >Five fields, UTC: minute hour day-of-month month day-of-week, e.g. 0 2 * *
            SUN.</rg-hint
          >
        </rg-field>
        <rg-field>
          <label rgLabel i18n="@@schedules.incremental">Incremental backups (cron, optional)</label>
          <input
            rgControl
            formControlName="incrementalCron"
            list="rg-sch-cron"
            autocomplete="off"
          />
          <rg-hint i18n="@@schedules.incrementalHint">Cluster mode only.</rg-hint>
        </rg-field>
        <datalist id="rg-sch-cron">
          @for (p of presets; track p.cron) {
            <option [value]="p.cron">{{ p.label }}</option>
          }
        </datalist>
        <rg-field>
          <label rgLabel i18n="@@schedules.databases">Databases (optional)</label>
          <input rgControl formControlName="databases" autocomplete="off" />
          <rg-hint i18n="@@schedules.databasesHint"
            >Comma-separated; empty: the whole cluster. Cluster mode only.</rg-hint
          >
        </rg-field>
        <rg-field>
          <label rgLabel i18n="@@schedules.retention">Retention (days)</label>
          <input rgControl type="number" min="1" formControlName="retentionDays" />
        </rg-field>
        <button
          class="btn btn-primary"
          type="submit"
          [disabled]="mutation.busy()"
          i18n="@@schedules.create"
        >
          Create schedule
        </button>
      </form>
    </section>

    <rg-skeleton [loading]="schedules.isLoading()">
      @if (schedules.error(); as e) {
        <rg-error-panel [error]="e" (retry)="schedules.reload()" />
      } @else if ((schedules.value() ?? []).length === 0) {
        <rg-empty-state
          class="rg-panel"
          icon="backup"
          i18n-heading="@@schedules.empty"
          heading="No backup schedules"
          i18n-message="@@schedules.emptyMessage"
          message="Create one to take backups automatically."
        />
      } @else {
        <div class="rg-table">
          <table class="table table-hover">
            <caption class="cdk-visually-hidden" i18n="@@schedules.caption">
              Backup schedules
            </caption>
            <thead>
              <tr>
                <th scope="col" i18n="@@schedules.name">Name</th>
                <th scope="col" i18n="@@schedules.colDestination">Destination</th>
                <th scope="col" i18n="@@schedules.colWhen">When (UTC)</th>
                <th scope="col" i18n="@@schedules.colRetention">Retention</th>
                <th scope="col" i18n="@@schedules.colNext">Next full backup</th>
                <th scope="col" i18n="@@schedules.colLast">Last run</th>
                <th scope="col" i18n="@@schedules.colActions">Actions</th>
              </tr>
            </thead>
            <tbody>
              @for (s of schedules.value(); track s.name) {
                <tr>
                  <th scope="row">{{ s.name }}</th>
                  <td>
                    <code>{{ s.destination }}</code>
                    @if (s.databases?.length) {
                      · {{ s.databases.join(', ') }}
                    }
                  </td>
                  <td>
                    <code>{{ s.fullCron }}</code>
                    @if (s.incrementalCron) {
                      <span i18n="@@schedules.plusIncremental">
                        · incremental <code>{{ s.incrementalCron }}</code></span
                      >
                    }
                  </td>
                  <td i18n="@@schedules.days">{{ s.retentionDays }} days</td>
                  <td>
                    @if (s.nextFullUnixMs) {
                      {{ s.nextFullUnixMs | date: 'yyyy-MM-dd HH:mm' : 'UTC' }}
                    } @else {
                      –
                    }
                  </td>
                  <td>
                    @if (s.lastOutcome) {
                      {{ s.lastFireUnixMs | date: 'yyyy-MM-dd HH:mm' : 'UTC' }}:
                      <code>{{ s.lastOutcome }}</code>
                    } @else {
                      <span i18n="@@schedules.never">Not run yet</span>
                    }
                  </td>
                  <td>
                    <button
                      class="btn btn-ghost btn-sm"
                      type="button"
                      [disabled]="mutation.busy()"
                      [attr.aria-label]="deleteLabel(s)"
                      (click)="remove(s)"
                      i18n="@@schedules.delete"
                    >
                      Delete
                    </button>
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      }
    </rg-skeleton>
  `,
})
export class SchedulesPage {
  private readonly api = inject(ApiClient);
  private readonly dialog = inject(Dialogs);
  protected readonly mutation = new Mutation();
  protected readonly presets = CRON_PRESETS;
  protected readonly form = new FormGroup({
    name: new FormControl('', { nonNullable: true, validators: [Validators.required] }),
    destination: new FormControl('', { nonNullable: true, validators: [Validators.required] }),
    fullCron: new FormControl('0 2 * * *', {
      nonNullable: true,
      validators: [Validators.required, cronValidator],
    }),
    incrementalCron: new FormControl('', { nonNullable: true, validators: [cronValidator] }),
    databases: new FormControl('', { nonNullable: true }),
    retentionDays: new FormControl(7, {
      nonNullable: true,
      validators: [Validators.required, Validators.min(1)],
    }),
  });

  protected readonly suggestions = resource({
    loader: async () => {
      const out = await destinationSuggestions(this.api);
      const dest = this.form.controls.destination;
      if (out.length && !dest.value) dest.setValue(out[0]);
      return out;
    },
  });

  protected readonly schedules = resource({
    loader: async () => (await this.api.get('/api/v1/backup-schedules')).schedules,
  });

  protected deleteLabel(s: Schedule): string {
    return $localize`:@@schedules.deleteLabel:Delete schedule ${s.name}:name:`;
  }

  protected async create(): Promise<void> {
    if (this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    const v = this.form.getRawValue();
    const ok = await this.mutation.run(
      () =>
        this.api.request('post', '/api/v1/backup-schedules', {
          body: {
            name: v.name.trim(),
            destination: v.destination.trim(),
            fullCron: v.fullCron.trim(),
            incrementalCron: v.incrementalCron.trim() || undefined,
            databases: databaseList(v.databases),
            retentionDays: v.retentionDays,
          },
        }),
      $localize`:@@schedules.created:Schedule created.`,
    );
    if (ok) {
      this.form.controls.name.reset();
      this.schedules.reload();
    }
  }

  protected async remove(s: Schedule): Promise<void> {
    if (
      !(await confirm(this.dialog, {
        title: $localize`:@@schedules.deleteTitle:Delete schedule ${s.name}:name:?`,
        message: $localize`:@@schedules.deleteMessage:No more backups are taken on this schedule. The backups it took stay at the destination.`,
        confirmLabel: $localize`:@@schedules.deleteConfirm:Delete`,
        typedConfirmation: s.name,
      }))
    )
      return;
    const ok = await this.mutation.run(
      () =>
        this.api.request('delete', '/api/v1/backup-schedules/{name}', { path: { name: s.name } }),
      $localize`:@@schedules.deleted:Schedule deleted.`,
    );
    if (ok) this.schedules.reload();
  }
}
