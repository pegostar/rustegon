import { Routes, UrlSegment } from '@angular/router';
import { CATEGORY_IDS, SettingsPage } from './settings.page';

// S17 (the parent route requires cluster_view; changes need cluster_manage). One route per
// category (ADR-050): the page is reused across them, so edits survive a change of category;
// an unknown id falls through to the not-found page.
export const SETTINGS_ROUTES: Routes = [
  { path: '', pathMatch: 'full', redirectTo: 'general' },
  {
    path: ':category',
    title: () => $localize`:@@title.settings:Settings · Rustegon`,
    canMatch: [
      (_route: unknown, segments: UrlSegment[]) => CATEGORY_IDS.includes(segments[0]?.path),
    ],
    // Guards also run when only the category changes: ask only when leaving the area.
    canDeactivate: [
      (page: SettingsPage, _route: unknown, _state: unknown, next: { url: string }) =>
        /^\/settings(\/|$)/.test(next.url) || page.canLeave(),
    ],
    component: SettingsPage,
  },
];
