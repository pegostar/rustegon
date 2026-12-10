import { Routes } from '@angular/router';

// S13 (angular-gui.md §4): `/changes?db=&coll=` live viewer, `/changes/subscriptions`.
export const CHANGES_ROUTES: Routes = [
  {
    path: '',
    title: () => $localize`:@@title.changes:Change streams · Rustegon`,
    loadComponent: () => import('./changes.page').then((m) => m.ChangesPage),
  },
  {
    path: 'subscriptions',
    title: () => $localize`:@@title.subscriptions:Subscriptions · Rustegon`,
    loadComponent: () => import('./subscriptions.page').then((m) => m.SubscriptionsPage),
  },
];
