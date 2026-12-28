import {
  ChangeDetectionStrategy,
  Component,
  computed,
  inject,
  resource,
  signal,
} from '@angular/core';
import { ApiClient } from '../../api/api-client';
import { ErrorPanel } from '../../shared/error-panel';
import { Icon } from '../../shared/icon';
import { Skeleton } from '../../shared/skeleton';
import { StatusBadge } from '../../shared/status-badge';
import { ClusterNav, isSingleNode, SingleNode } from './common';

/** Rows drawn at once: a store may hold thousands of ranges, a page must not. */
export const MAX_ROWS = 200;

/** A key as the API gives it (hex), cut to what tells two neighbours apart at a glance. */
export const shortKey = (hex: string): string => (hex.length > 32 ? `${hex.slice(0, 32)}…` : hex);

/**
 * S20 ranges, the part of 1.0 (DEC-059): `GET /cluster/ranges`, read only, with the ranges
 * nobody serves first. Size, load and per-replica progress are not in the API yet.
 */
@Component({
  selector: 'rg-ranges-page',
  imports: [ClusterNav, ErrorPanel, Icon, SingleNode, Skeleton, StatusBadge],
  changeDetection: ChangeDetectionStrategy.OnPush,
  styleUrl: '../security/page.scss',
  template: `
    <header class="rg-page-header rg-hero">
      <div class="rg-hero-title">
        <span class="rg-page-icon"><rg-icon name="data" /></span>
        <h1 i18n="@@ranges.heading">Ranges</h1>
      </div>
      <div class="rg-actions">
        <button class="btn btn-glass" type="button" (click)="ranges.reload()">
          <rg-icon name="refresh" /><span i18n="@@ranges.refresh">Refresh</span>
        </button>
      </div>
    </header>
    <rg-cluster-nav />

    <rg-skeleton [loading]="ranges.isLoading()">
      @if (single()) {
        <rg-single-node />
      } @else if (ranges.error(); as e) {
        <rg-error-panel [error]="e" (retry)="ranges.reload()" />
      } @else if (ranges.value(); as r) {
        <div class="form-actions">
          <rg-status-badge [status]="unserved() === 0 ? 'ok' : 'error'" [label]="unservedLabel()" />
          <label>
            <input
              type="checkbox"
              class="form-check-input"
              [checked]="onlyUnserved()"
              (change)="onlyUnserved.set(!onlyUnserved())"
            />
            <span i18n="@@ranges.only">Only those without a leaseholder</span>
          </label>
        </div>
        <div class="rg-table">
          <table class="table table-hover">
            <caption class="cdk-visually-hidden" i18n="@@ranges.caption">
              Ranges of the store
            </caption>
            <thead>
              <tr>
                <th scope="col" i18n="@@ranges.colRange">Range</th>
                <th scope="col" i18n="@@ranges.colLeaseholder">Leaseholder</th>
                <th scope="col" i18n="@@ranges.colLeader">Leader</th>
                <th scope="col" i18n="@@ranges.colVoters">Replicas on nodes</th>
                <th scope="col" i18n="@@ranges.colStart">First key</th>
                <th scope="col" i18n="@@ranges.colEnd">End key</th>
              </tr>
            </thead>
            <tbody>
              @for (g of shown(); track g.rangeId) {
                <tr>
                  <th scope="row">{{ g.rangeId }}</th>
                  <td>
                    @if (g.leaseholderId) {
                      {{ g.leaseholderId }}
                    } @else {
                      <rg-status-badge status="error" i18n-label="@@ranges.noLease" label="None" />
                    }
                  </td>
                  <td>{{ g.leaderId ?? '—' }}</td>
                  <td>{{ g.voters.join(', ') }}</td>
                  <td>
                    <code [title]="g.startKey">{{ key(g.startKey) || '—' }}</code>
                  </td>
                  <td>
                    <code [title]="g.endKey">{{ key(g.endKey) || '—' }}</code>
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
        @if (matching().length > shown().length) {
          <p class="hint" i18n="@@ranges.more">
            The first {{ shown().length }} of {{ matching().length }} ranges.
          </p>
        }
        <p class="hint" i18n="@@ranges.view">
          The ranges node {{ r.nodeId }} holds a replica of, as it sees them. Keys are in
          hexadecimal; a dash is the start or the end of the key space.
        </p>
      }
    </rg-skeleton>
  `,
})
export class RangesPage {
  private readonly api = inject(ApiClient);
  protected readonly key = shortKey;
  protected readonly onlyUnserved = signal(false);

  protected readonly ranges = resource({ loader: () => this.api.get('/api/v1/cluster/ranges') });
  protected readonly single = computed(() => isSingleNode(this.ranges.error()));
  private readonly all = computed(() => (this.ranges.hasValue() ? this.ranges.value().ranges : []));
  protected readonly unserved = computed(() => this.all().filter((g) => !g.leaseholderId).length);
  protected readonly matching = computed(() => {
    const without = this.all().filter((g) => !g.leaseholderId);
    return this.onlyUnserved()
      ? without
      : [...without, ...this.all().filter((g) => g.leaseholderId)];
  });
  protected readonly shown = computed(() => this.matching().slice(0, MAX_ROWS));

  protected readonly unservedLabel = computed(() =>
    this.unserved() === 0
      ? $localize`:@@ranges.allServed:Every range has a leaseholder`
      : $localize`:@@ranges.unserved:Ranges without a leaseholder: ${this.unserved()}:count:`,
  );
}
