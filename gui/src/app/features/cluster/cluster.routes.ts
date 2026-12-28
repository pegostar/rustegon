import { Routes } from '@angular/router';

// S19 and S20, 1.0 part: read only (the parent route requires cluster_view).
export const CLUSTER_ROUTES: Routes = [
  { path: '', pathMatch: 'full', redirectTo: 'nodes' },
  {
    path: 'nodes',
    title: () => $localize`:@@title.nodes:Nodes · Rustegon`,
    loadComponent: () => import('./nodes.page').then((m) => m.NodesPage),
  },
  {
    path: 'ranges',
    title: () => $localize`:@@title.ranges:Ranges · Rustegon`,
    loadComponent: () => import('./ranges.page').then((m) => m.RangesPage),
  },
];
