import { ChangeDetectionStrategy, Component } from '@angular/core';
import { RouterLink, RouterLinkActive } from '@angular/router';
import { ApiError } from '../../api/api-error';
import { EmptyState } from '../../shared/empty-state';
import { Icon } from '../../shared/icon';

/** RGN-2009 `reason = single_node`: the node is not part of a cluster, nothing failed. */
export const isSingleNode = (e: unknown): boolean =>
  e instanceof ApiError && e.code === 2009 && e.details['reason'] === 'single_node';

@Component({
  selector: 'rg-cluster-nav',
  imports: [Icon, RouterLink, RouterLinkActive],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <nav
      class="nav nav-tabs rg-subnav"
      i18n-aria-label="@@cluster.nav"
      aria-label="Cluster sections"
    >
      <a
        class="nav-link"
        routerLink="/cluster/nodes"
        routerLinkActive="active"
        ariaCurrentWhenActive="page"
        ><rg-icon name="dns" /><span i18n="@@cluster.nodes">Nodes</span></a
      >
      <a
        class="nav-link"
        routerLink="/cluster/ranges"
        routerLinkActive="active"
        ariaCurrentWhenActive="page"
        ><rg-icon name="data" /><span i18n="@@cluster.ranges">Ranges</span></a
      >
    </nav>
  `,
})
export class ClusterNav {}

@Component({
  selector: 'rg-single-node',
  imports: [EmptyState],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <rg-empty-state
      class="rg-panel"
      icon="dns"
      i18n-heading="@@cluster.single"
      heading="This node is not in a cluster"
      i18n-message="@@cluster.singleMessage"
      message="It serves all its data by itself. Nodes and ranges are shown in cluster mode."
    />
  `,
})
export class SingleNode {}
