import { ChangeDetectionStrategy, Component, computed, inject, resource } from '@angular/core';
import { ApiClient } from '../../api/api-client';
import type { components } from '../../api/schema';
import { ErrorPanel } from '../../shared/error-panel';
import { Icon } from '../../shared/icon';
import { Skeleton } from '../../shared/skeleton';
import { Status, StatusBadge } from '../../shared/status-badge';
import { ClusterNav, isSingleNode, SingleNode } from './common';

type Member = components['schemas']['ClusterMemberJson'];

/** What matters most about a node first: gone, then leaving, then draining, then its liveness. */
export function nodeStatus(m: Member): { status: Status; label: string } {
  const l = m.liveness;
  if (!l) return { status: 'neutral', label: $localize`:@@nodes.unknown:Unknown` };
  if (l.membership === 'decommissioned')
    return { status: 'neutral', label: $localize`:@@nodes.decommissioned:Decommissioned` };
  if (l.status === 'dead') return { status: 'error', label: $localize`:@@nodes.dead:Dead` };
  if (l.status === 'suspect') return { status: 'warn', label: $localize`:@@nodes.suspect:Suspect` };
  if (l.membership === 'decommissioning')
    return { status: 'warn', label: $localize`:@@nodes.decommissioning:Decommissioning` };
  if (l.draining) return { status: 'warn', label: $localize`:@@nodes.draining:Draining` };
  return { status: 'ok', label: $localize`:@@nodes.live:Live` };
}

/**
 * S19 nodes, the part of 1.0 (DEC-059): what `GET /cluster/members` and the lease counts of
 * `GET /cluster/ranges` say, read only. Drain, decommission, versions and the load of a node come
 * with 1.x; meanwhile the CLI has the actions.
 */
@Component({
  selector: 'rg-nodes-page',
  imports: [ClusterNav, ErrorPanel, Icon, SingleNode, Skeleton, StatusBadge],
  changeDetection: ChangeDetectionStrategy.OnPush,
  styleUrl: '../security/page.scss',
  template: `
    <header class="rg-page-header rg-hero">
      <div class="rg-hero-title">
        <span class="rg-page-icon"><rg-icon name="dns" /></span>
        <h1 i18n="@@nodes.heading">Nodes</h1>
      </div>
      <div class="rg-actions">
        <button class="btn btn-glass" type="button" (click)="cluster.reload()">
          <rg-icon name="refresh" /><span i18n="@@nodes.refresh">Refresh</span>
        </button>
      </div>
    </header>
    <rg-cluster-nav />

    <rg-skeleton [loading]="cluster.isLoading()">
      @if (single()) {
        <rg-single-node />
      } @else if (cluster.error(); as e) {
        <rg-error-panel [error]="e" (retry)="cluster.reload()" />
      } @else if (cluster.value(); as c) {
        @if (c.joint) {
          <p class="hint" i18n="@@nodes.joint">A change of the members is in progress.</p>
        }
        <div class="rg-table">
          <table class="table table-hover">
            <caption class="cdk-visually-hidden" i18n="@@nodes.caption">
              Nodes of the cluster
            </caption>
            <thead>
              <tr>
                <th scope="col" i18n="@@nodes.colNode">Node</th>
                <th scope="col" i18n="@@nodes.colStatus">Status</th>
                <th scope="col" i18n="@@nodes.colRole">Role in range 1</th>
                <th scope="col" i18n="@@nodes.colAddress">Peer address</th>
                <th scope="col" i18n="@@nodes.colLocality">Locality</th>
                <th scope="col" i18n="@@nodes.colLeases">Leases</th>
              </tr>
            </thead>
            <tbody>
              @for (m of c.members; track m.nodeId) {
                <tr>
                  <th scope="row">
                    {{ m.nodeId }}
                    @if (m.name) {
                      <code>{{ m.name }}</code>
                    }
                    @if (m.local) {
                      <span class="hint" i18n="@@nodes.local">(answering)</span>
                    }
                  </th>
                  <td><rg-status-badge [status]="state(m).status" [label]="state(m).label" /></td>
                  <td>{{ role(m) }}</td>
                  <td>
                    <code>{{ m.peerAddress ?? '—' }}</code>
                  </td>
                  <td>{{ m.locality ?? '—' }}</td>
                  <td>{{ c.leases.get(m.nodeId) ?? 0 }}</td>
                </tr>
              }
            </tbody>
          </table>
        </div>
        <p class="hint" i18n="@@nodes.view">
          As node {{ c.nodeId }} sees the cluster. A node is drained or decommissioned with the
          rustegon command.
        </p>
      }
    </rg-skeleton>
  `,
})
export class NodesPage {
  private readonly api = inject(ApiClient);
  protected readonly state = nodeStatus;

  protected readonly cluster = resource({
    loader: async () => {
      const [members, ranges] = await Promise.all([
        this.api.get('/api/v1/cluster/members'),
        this.api.get('/api/v1/cluster/ranges'),
      ]);
      return { ...members, leases: new Map(ranges.leaseCounts.map((l) => [l.nodeId, l.leases])) };
    },
  });
  protected readonly single = computed(() => isSingleNode(this.cluster.error()));

  protected role(m: Member): string {
    if (m.leader) return $localize`:@@nodes.leader:Leader`;
    switch (m.role) {
      case 'voter':
        return $localize`:@@nodes.voter:Voter`;
      case 'learner':
        return $localize`:@@nodes.learner:Learner`;
      case 'outgoing':
        return $localize`:@@nodes.outgoing:Leaving`;
      case 'none':
        return $localize`:@@nodes.none:None`;
    }
  }
}
