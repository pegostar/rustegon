import {
  ChangeDetectionStrategy,
  Component,
  computed,
  DestroyRef,
  ElementRef,
  inject,
  InjectionToken,
  input,
  LOCALE_ID,
  resource,
  signal,
  viewChild,
} from '@angular/core';
import { RouterLink } from '@angular/router';
import { ApiClient } from '../../api/api-client';
import type { components } from '../../api/schema';
import { PermissionsService } from '../../core/permissions.service';
import { NotificationService } from '../../core/notification.service';
import { confirm } from '../../shared/confirm-dialog';
import { Dialogs } from '../../shared/dialog';
import { EmptyState } from '../../shared/empty-state';
import { ErrorPanel } from '../../shared/error-panel';
import { Icon, IconName } from '../../shared/icon';
import { Skeleton } from '../../shared/skeleton';
import { StatusBadge } from '../../shared/status-badge';
import { Mutation } from '../security/common';
import { settingText } from './setting-text';

type Setting = components['schemas']['SettingJson'];
export type Kind = 'bool' | 'integer' | 'string' | 'path' | 'enum' | 'string_list' | 'table';
export type TabId =
  | 'general'
  | 'network'
  | 'access'
  | 'limits'
  | 'audit'
  | 'storage'
  | 'cluster'
  | 'backup'
  | 'other';
export type GroupId =
  | 'node'
  | 'logging'
  | 'listeners'
  | 'security'
  | 'certificates'
  | 'sessions'
  | 'credentials'
  | 'lockout'
  | 'limitsGeneral'
  | 'limitsSignIn'
  | 'limitsSessions'
  | 'limitsRequests'
  | 'limitsAdmin'
  | 'audit'
  | 'engine'
  | 'retention'
  | 'import'
  | 'encryption'
  | 'membership'
  | 'ranges'
  | 'replication'
  | 'xdc'
  | 'backup'
  | 'other';
export type Unit = 'seconds' | 'millis' | 'bytes' | 'perMin' | 'perSec';

/** rustegon-common `redacted::REDACTED`: what the server returns for a secret setting. */
const REDACTED = '‹redacted›';

/** Secret settings (`Sensitivity::Secret`) arrive redacted and are never shown or edited. */
export const isSecret = (s: Setting): boolean =>
  s.locked === 'secret' || s.value.includes(REDACTED) || s.defaultValue.includes(REDACTED);

/** Pause between readiness probes while the node restarts; tests swap it for an immediate one. */
export const RESTART_POLL_WAIT = new InjectionToken<() => Promise<void>>('RESTART_POLL_WAIT', {
  providedIn: 'root',
  factory: () => () => new Promise((resolve) => setTimeout(resolve, 1500)),
});
/** Probes before the page stops waiting (about two minutes with the default pause). */
const RESTART_POLLS = 80;

/**
 * Categories of the Settings area and their groups, in display order (angular-gui.md S17 "1.0",
 * ADR-050). A setting goes to the group with the longest key prefix that matches it, so
 * `auth.session_*` wins over `auth.*`; a setting matched by none goes to "other".
 */
const CATEGORIES: { id: TabId; icon: IconName; groups: [GroupId, string[]][] }[] = [
  {
    id: 'general',
    icon: 'settings',
    groups: [
      ['node', ['node.', 'gui.', 'dev.']],
      ['logging', ['log.']],
    ],
  },
  {
    id: 'network',
    icon: 'language',
    groups: [
      ['listeners', ['listen.']],
      ['security', ['security.']],
      ['certificates', ['tls.']],
    ],
  },
  {
    id: 'access',
    icon: 'users',
    groups: [
      ['sessions', ['auth.session_']],
      ['credentials', ['auth.']],
      ['lockout', ['lockout.']],
    ],
  },
  {
    id: 'limits',
    icon: 'chart',
    groups: [
      ['limitsGeneral', ['rate_limit.']],
      ['limitsSignIn', ['rate_limit.auth_']],
      ['limitsSessions', ['rate_limit.session_']],
      ['limitsRequests', ['rate_limit.request_']],
      ['limitsAdmin', ['rate_limit.admin_']],
    ],
  },
  { id: 'audit', icon: 'history', groups: [['audit', ['audit.']]] },
  {
    id: 'storage',
    icon: 'data',
    groups: [
      ['engine', ['storage.', 'txn.', 'query.', 'index.']],
      ['retention', ['gc.', 'ttl.', 'cdc.']],
      ['import', ['import.']],
      ['encryption', ['storage.encryption', 'storage.kms']],
    ],
  },
  {
    id: 'cluster',
    icon: 'dns',
    groups: [
      ['membership', ['cluster.']],
      ['ranges', ['range.']],
      ['replication', ['raft.', 'closed_ts.']],
      ['xdc', ['xdc.']],
    ],
  },
  { id: 'backup', icon: 'backup', groups: [['backup', ['backup.']]] },
];

/** Ids a `/settings/<id>` route accepts. */
export const CATEGORY_IDS: readonly string[] = [...CATEGORIES.map((c) => c.id), 'other'];

/** Category and group of a setting. */
export function placeOf(name: string): { tab: TabId; group: GroupId } {
  let best: { tab: TabId; group: GroupId } = { tab: 'other', group: 'other' };
  let length = 0;
  for (const c of CATEGORIES)
    for (const [group, prefixes] of c.groups)
      for (const p of prefixes)
        if (p.length > length && name.startsWith(p)) {
          best = { tab: c.id, group };
          length = p.length;
        }
  return best;
}

export const tabOf = (name: string): TabId => placeOf(name).tab;

/** The unit a key's suffix declares (S17 "Units"); the stored value stays the raw number. */
export function unitOf(name: string): Unit | undefined {
  if (name.endsWith('_secs')) return 'seconds';
  if (name.endsWith('_ms')) return 'millis';
  if (name.endsWith('_size') || name.endsWith('_bytes')) return 'bytes';
  if (name.endsWith('_per_min')) return 'perMin';
  if (name.endsWith('_per_sec')) return 'perSec';
  return undefined;
}

/**
 * A duration or a size in words ("2 hours", "64 MiB"), or '' when the number already says it
 * (under a minute, under 1 KiB, not a whole number).
 */
export function readable(unit: Unit | undefined, text: string, locale: string): string {
  const t = text.trim();
  if (!/^\d+$/.test(t)) return '';
  let n = Number(t);
  if (unit === 'seconds') {
    if (n < 60) return '';
    const parts: string[] = [];
    for (const [name, size] of [
      ['day', 86400],
      ['hour', 3600],
      ['minute', 60],
      ['second', 1],
    ] as const) {
      const q = Math.floor(n / size);
      n -= q * size;
      if (q)
        parts.push(
          new Intl.NumberFormat(locale, { style: 'unit', unit: name, unitDisplay: 'long' }).format(
            q,
          ),
        );
    }
    return parts.join(' ');
  }
  if (unit === 'bytes') {
    if (n < 1024) return '';
    const names = ['KiB', 'MiB', 'GiB', 'TiB'];
    let i = -1;
    while (n >= 1024 && i < names.length - 1) {
      n /= 1024;
      i++;
    }
    return `${new Intl.NumberFormat(locale, { maximumFractionDigits: 1 }).format(n)} ${names[i]}`;
  }
  return '';
}

function unquote(t: string): string {
  if (t.length >= 2 && t.startsWith("'") && t.endsWith("'")) return t.slice(1, -1);
  try {
    const v: unknown = JSON.parse(t);
    return typeof v === 'string' ? v : t;
  } catch {
    return t;
  }
}

/** The strings of a TOML array of basic or literal strings. */
export function tomlItems(t: string): string[] {
  const out: string[] = [];
  for (const m of t.matchAll(/'([^']*)'|"((?:[^"\\]|\\.)*)"/g))
    out.push(m[1] ?? (JSON.parse(`"${m[2]}"`) as string));
  return out;
}

/** TOML text → form text (strings unquoted, lists comma-separated). */
export function fromToml(kind: Kind, toml: string): string {
  const t = toml.trim();
  switch (kind) {
    case 'string':
    case 'path':
    case 'enum':
      return unquote(t);
    case 'string_list':
      return tomlItems(t).join(', ');
    default:
      return t;
  }
}

/** Form text → TOML text (JSON string syntax is a valid TOML basic string). */
export function toToml(kind: Kind, text: string): string {
  switch (kind) {
    case 'string':
    case 'path':
    case 'enum':
      return JSON.stringify(text);
    case 'string_list':
      return `[${text
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
        .map((s) => JSON.stringify(s))
        .join(', ')}]`;
    default:
      return text.trim();
  }
}

/** The value a change starts from: the configured one (pending restart) or the running one. */
const configured = (s: Setting): string => s.pendingValue ?? s.value;
const same = (s: Setting, a: string, b: string): boolean =>
  toToml(s.kind as Kind, fromToml(s.kind as Kind, a)) ===
  toToml(s.kind as Kind, fromToml(s.kind as Kind, b));

interface Section {
  key: string;
  title: string;
  settings: Setting[];
}

/**
 * S17 Settings area (PD-126, PD-230, ADR-050): one route per category, the settings of a
 * category grouped by topic and edited in place, a search over every category, and one bar for
 * the changes not saved yet. Runtime settings apply at once; the others are written to
 * rustegon.toml and apply when the node restarts, from the "Restart the database" button of the
 * banner. Settings the console may not change are shown read-only with the reason (secrets,
 * tables, set by the environment or a --set option, the data directory and store encryption).
 * Edits are kept while moving between categories: the component is reused across them.
 */
@Component({
  selector: 'rg-settings-page',
  imports: [EmptyState, ErrorPanel, Icon, RouterLink, Skeleton, StatusBadge],
  changeDetection: ChangeDetectionStrategy.OnPush,
  styleUrl: '../security/page.scss',
  host: {
    '(window:beforeunload)': 'onUnload($event)',
    '(document:keydown)': 'onKey($event)',
  },
  template: `
    <header class="rg-page-header rg-hero">
      <div class="rg-hero-title">
        <span class="rg-page-icon"><rg-icon name="settings" /></span>
        <div>
          <h1 i18n="@@settings.heading">Settings</h1>
          <p class="rg-subtitle" i18n="@@settings.intro2">
            Runtime settings apply at once. The others are saved in the configuration file and apply
            when the database restarts.
          </p>
        </div>
      </div>
      <div class="rg-actions">
        <button class="btn btn-glass" type="button" (click)="settings.reload()">
          <rg-icon name="refresh" /><span i18n="@@settings.refresh">Refresh</span>
        </button>
      </div>
    </header>
    @if (lastRestartError(); as e) {
      <p class="alert alert-danger" role="alert" i18n="@@settings.restartFailed">
        The last restart could not use the changed settings, so the database runs with the previous
        ones: {{ e }}
      </p>
    }
    <rg-skeleton [loading]="settings.isLoading()">
      @if (settings.error(); as e) {
        <rg-error-panel [error]="e" (retry)="settings.reload()" />
      } @else if (settings.hasValue()) {
        <div class="area">
          <nav class="cats rg-panel" i18n-aria-label="@@settings.tabs" aria-label="Setting groups">
            <label class="cdk-visually-hidden" for="settings-search" i18n="@@settings.search"
              >Search all settings</label
            >
            <input
              #search
              class="form-control"
              id="settings-search"
              type="search"
              autocomplete="off"
              i18n-placeholder="@@settings.search"
              placeholder="Search all settings"
              [value]="query()"
              (input)="query.set($any($event.target).value)"
            />
            <ul>
              @for (c of categories(); track c.id) {
                <li>
                  <a
                    class="cat"
                    [routerLink]="['/settings', c.id]"
                    [attr.aria-current]="!searching() && c.id === tab() ? 'page' : null"
                  >
                    <rg-icon [name]="c.icon" />
                    <span>{{ tabLabel(c.id) }}</span>
                    @if (c.pending) {
                      <span class="dot"></span>
                      <span class="cdk-visually-hidden" i18n="@@settings.catPending"
                        >, changes waiting for a restart</span
                      >
                    }
                    <span class="count" aria-hidden="true">{{ c.count }}</span>
                  </a>
                </li>
              }
            </ul>
          </nav>

          <div class="content">
            @if (pending().length || phase() !== 'idle') {
              <section class="rg-panel restart" aria-labelledby="restart-heading">
                <h2 id="restart-heading" i18n="@@settings.restartHeading">
                  Changes waiting for a restart
                </h2>
                <ul>
                  @for (s of pending(); track s.name) {
                    <li>
                      {{ label(s) }} (<code>{{ s.name }}</code
                      >): <code>{{ s.value }}</code> →
                      <code>{{ s.pendingValue }}</code>
                    </li>
                  }
                </ul>
                <p class="hint" i18n="@@settings.restartHint">
                  Restarting stops the database for a few seconds; open sessions stay signed in. If
                  you changed a listen address, open the console at the new address afterwards.
                </p>
                <p role="status">
                  @switch (phase()) {
                    @case ('restarting') {
                      <span i18n="@@settings.restarting">Restarting the database…</span>
                    }
                    @case ('lost') {
                      <span i18n="@@settings.restartLost">
                        The database does not answer at this address yet. If you changed a listen
                        address, open the console at the new one.
                      </span>
                    }
                  }
                </p>
                @if (canEdit) {
                  <button
                    class="btn btn-primary"
                    type="button"
                    [disabled]="phase() === 'restarting' || dirtyNames().length > 0"
                    (click)="restart()"
                  >
                    <rg-icon name="refresh" /><span i18n="@@settings.restartButton"
                      >Restart the database</span
                    >
                  </button>
                }
              </section>
            }

            <form (submit)="$event.preventDefault(); save()" novalidate>
              <h2 class="cat-title" aria-live="polite">
                @if (searching()) {
                  <span i18n="@@settings.matches">Settings found: {{ matchCount() }}</span>
                } @else {
                  {{ tabLabel(tab()) }}
                }
              </h2>
              @for (sec of sections(); track sec.key) {
                <section class="rg-panel group" [attr.aria-labelledby]="'group-' + sec.key">
                  <h3 [id]="'group-' + sec.key">{{ sec.title }}</h3>
                  @for (s of sec.settings; track s.name) {
                    <div class="setting" [class.dirty]="isDirty(s)">
                      <div>
                        <div class="head">
                          <label class="fw-semibold" [attr.for]="fieldId(s)">{{ label(s) }}</label>
                          @if (!s.runtimeMutable) {
                            <rg-status-badge
                              status="neutral"
                              i18n-label="@@settings.restartOnly"
                              label="Restart required"
                            />
                          }
                          @if (s.pendingValue !== undefined && s.pendingValue !== null) {
                            <rg-status-badge
                              status="warn"
                              i18n-label="@@settings.pending"
                              label="Waiting for restart"
                            />
                          } @else if (!secret(s) && s.value !== s.defaultValue) {
                            <rg-status-badge
                              status="info"
                              i18n-label="@@settings.changed"
                              label="Changed"
                            />
                          }
                        </div>
                        <code class="key">{{ s.name }}</code>
                        <p class="hint" [id]="fieldId(s) + '-d'">{{ doc(s) }}</p>
                      </div>
                      <div class="control">
                        @if (secret(s)) {
                          <p class="rg-muted" i18n="@@settings.secretHidden">
                            Secret: hidden, set by reference in rustegon.toml.
                          </p>
                        } @else if (!editable(s)) {
                          <p>
                            <code>{{ configuredValue(s) }}</code>
                            <span class="rg-muted"> · {{ lockReason(s) }}</span>
                          </p>
                        } @else {
                          @switch (s.kind) {
                            @case ('bool') {
                              <div class="form-check form-switch">
                                <input
                                  class="form-check-input"
                                  type="checkbox"
                                  role="switch"
                                  [id]="fieldId(s)"
                                  [attr.aria-describedby]="fieldId(s) + '-d'"
                                  [checked]="text(s) === 'true'"
                                  (change)="
                                    setText(s, $any($event.target).checked ? 'true' : 'false')
                                  "
                                />
                              </div>
                            }
                            @case ('enum') {
                              <select
                                class="form-select"
                                [id]="fieldId(s)"
                                [attr.aria-describedby]="fieldId(s) + '-d'"
                                (change)="setText(s, $any($event.target).value)"
                              >
                                @for (c of s.choices ?? []; track c) {
                                  <option [value]="c" [selected]="c === text(s)">{{ c }}</option>
                                }
                              </select>
                            }
                            @case ('integer') {
                              <div class="input-group">
                                <input
                                  class="form-control"
                                  type="number"
                                  step="1"
                                  [id]="fieldId(s)"
                                  [attr.min]="s.min"
                                  [attr.max]="s.max"
                                  [attr.aria-describedby]="fieldId(s) + '-d'"
                                  [attr.aria-invalid]="invalid(s)"
                                  [value]="text(s)"
                                  (input)="setText(s, $any($event.target).value)"
                                />
                                @if (unitLabel(s); as u) {
                                  <span class="input-group-text">{{ u }}</span>
                                }
                              </div>
                              @if (invalid(s)) {
                                <p class="invalid" i18n="@@settings.range">
                                  Enter a whole number from {{ s.min }} to {{ s.max }}.
                                </p>
                              } @else if (human(s, text(s)); as h) {
                                <p class="human">= {{ h }}</p>
                              }
                            }
                            @default {
                              <input
                                class="form-control"
                                autocomplete="off"
                                [id]="fieldId(s)"
                                [attr.aria-describedby]="fieldId(s) + '-d'"
                                [value]="text(s)"
                                (input)="setText(s, $any($event.target).value)"
                              />
                              @if (s.kind === 'string_list') {
                                <p class="rg-muted small" i18n="@@settings.listHint">
                                  Comma-separated.
                                </p>
                              }
                            }
                          }
                        }
                        <p class="rg-muted small">
                          <span class="me-1" i18n="@@settings.defaultIs">Default:</span>
                          <code>{{ secret(s) ? '—' : s.defaultValue || '""' }}</code>
                          @if (s.pendingValue !== undefined && s.pendingValue !== null) {
                            ·
                            <span class="me-1" i18n="@@settings.runningIs"
                              >In use until the restart:</span
                            >
                            <code>{{ s.value }}</code>
                          }
                          @if (editable(s) && !same(s, toTomlOf(s), s.defaultValue)) {
                            ·
                            <button
                              class="btn btn-link btn-sm p-0"
                              type="button"
                              (click)="setText(s, defaultText(s))"
                              [attr.aria-label]="resetLabel(s.name)"
                              i18n="@@settings.useDefault"
                            >
                              Use the default
                            </button>
                          }
                        </p>
                      </div>
                    </div>
                  }
                </section>
              } @empty {
                <rg-empty-state
                  icon="settings"
                  i18n-heading="@@settings.noMatch"
                  heading="No setting matches the search."
                />
              }
              @if (canEdit) {
                @if (mutation.error(); as e) {
                  <rg-error-panel [error]="e" />
                }
                @if (dirtyNames().length) {
                  <div class="savebar rg-glass-strong">
                    <span role="status" i18n="@@settings.unsaved"
                      >Unsaved changes: {{ dirtyNames().length }}</span
                    >
                    <button
                      class="btn btn-glass"
                      type="button"
                      [disabled]="mutation.busy()"
                      (click)="discard()"
                      i18n="@@settings.discard"
                    >
                      Discard changes
                    </button>
                    <button
                      class="btn btn-primary"
                      type="submit"
                      [disabled]="mutation.busy() || anyInvalid()"
                    >
                      <span i18n="@@settings.saveChanges">Save changes</span>
                      ({{ dirtyNames().length }})
                    </button>
                  </div>
                }
              }
            </form>
          </div>
        </div>
      }
    </rg-skeleton>
  `,
  styles: `
    .area {
      display: grid;
      grid-template-columns: 17rem minmax(0, 1fr);
      gap: calc(var(--rg-space) * 1.25);
      align-items: start;
    }
    .cats {
      position: sticky;
      top: calc(var(--rg-topbar-h) + 1.5rem);
      display: flex;
      flex-direction: column;
      gap: 0.75rem;
      padding: 0.9rem 0.75rem;
    }
    .cats ul {
      display: flex;
      flex-direction: column;
      gap: 0.2rem;
      margin: 0;
      padding: 0;
      list-style: none;
    }
    .cat {
      display: flex;
      gap: 0.6rem;
      align-items: center;
      padding: 0.5rem 0.6rem;
      font-weight: 600;
      color: var(--rg-text);
      text-decoration: none;
      white-space: nowrap;
      border: 1.5px solid transparent;
      border-radius: var(--rg-radius);
      transition: background-color var(--rg-dur) var(--rg-ease);
    }
    .cat:hover {
      background-color: var(--rg-hover);
    }
    .cat rg-icon {
      color: var(--rg-text-muted);
    }
    /* Current category (ADR-050): the accent rim on neutral glass; aria-current is the state. */
    .cat[aria-current] {
      background:
        linear-gradient(var(--rg-glass-fill-strong), var(--rg-glass-fill-strong)) padding-box,
        var(--rg-rim) border-box;
    }
    .cat[aria-current] rg-icon {
      color: var(--rg-accent-text);
    }
    .count {
      margin-left: auto;
      font: var(--rg-font-body-small);
      color: var(--rg-text-muted);
    }
    .dot {
      flex: none;
      width: 0.45rem;
      height: 0.45rem;
      background: var(--rg-rust-1);
      border-radius: 50%;
      box-shadow: 0 0 0 3px var(--rg-warning-soft);
    }
    .content,
    form {
      display: flex;
      flex-direction: column;
      gap: var(--rg-space);
      min-width: 0;
    }
    .cat-title {
      margin: 0.25rem 0.25rem 0;
      font: var(--rg-font-headline-small);
    }
    .group h3 {
      margin: 0 0 0.25rem;
      font: var(--rg-font-label-medium);
      color: var(--rg-text-muted);
      text-transform: uppercase;
      letter-spacing: 0.08em;
    }
    .setting {
      display: grid;
      grid-template-columns: minmax(0, 1fr) minmax(12rem, 19rem);
      gap: 0.5rem 1.75rem;
      align-items: start;
      padding: 0.95rem 0;
      border-top: 1px solid var(--rg-hairline);
    }
    h3 + .setting {
      border-top: 0;
    }
    .head {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      align-items: center;
    }
    .key {
      display: block;
      margin-top: 0.15rem;
      font-size: 0.75rem;
      color: var(--rg-text-muted);
    }
    .hint {
      margin: 0.3rem 0 0;
      color: var(--rg-text-muted);
    }
    .control {
      display: flex;
      flex-direction: column;
      gap: 0.3rem;
    }
    .control p {
      margin: 0;
    }
    .control .form-switch {
      align-self: flex-end;
    }
    /* A value not saved yet is marked on its field (S17 "Unsaved changes"). */
    .dirty .form-control,
    .dirty .form-select {
      border-color: var(--rg-accent);
      box-shadow: 0 0 0 1px var(--rg-accent-soft);
    }
    .human {
      font: var(--rg-font-body-small);
      color: var(--rg-accent-text);
    }
    .invalid {
      color: var(--rg-danger);
    }
    code {
      overflow-wrap: anywhere;
    }
    .savebar {
      position: sticky;
      bottom: 1rem;
      z-index: 5;
      display: flex;
      flex-wrap: wrap;
      gap: 0.6rem;
      align-items: center;
      align-self: center;
      padding: 0.5rem 0.6rem 0.5rem 1.1rem;
      font-weight: 600;
      border-radius: var(--rg-radius-xl);
    }
    @media (width < 960px) {
      .area {
        grid-template-columns: minmax(0, 1fr);
      }
      .cats {
        position: static;
      }
      .cats ul {
        flex-direction: row;
        overflow-x: auto;
      }
      .setting {
        grid-template-columns: minmax(0, 1fr);
      }
    }
  `,
})
export class SettingsPage {
  private readonly api = inject(ApiClient);
  private readonly dialog = inject(Dialogs);
  private readonly notify = inject(NotificationService);
  private readonly wait = inject(RESTART_POLL_WAIT);
  private readonly locale = inject(LOCALE_ID);
  private readonly searchBox = viewChild<ElementRef<HTMLInputElement>>('search');
  protected readonly canEdit = inject(PermissionsService).can('cluster_manage', 'cluster');
  protected readonly mutation = new Mutation();
  /** The `/settings/<id>` route parameter (component input binding). */
  readonly category = input<string>('general');
  protected readonly tab = computed<TabId>(() =>
    CATEGORY_IDS.includes(this.category()) ? (this.category() as TabId) : 'general',
  );
  protected readonly query = signal('');
  protected readonly searching = computed(() => this.query().trim().length > 0);
  /** Form text of the fields changed and not saved yet, by setting name. */
  protected readonly drafts = signal<Record<string, string>>({});
  protected readonly phase = signal<'idle' | 'restarting' | 'lost'>('idle');
  private destroyed = false;

  protected readonly settings = resource({
    loader: () => this.api.get('/api/v1/settings'),
  });

  private readonly all = computed(() =>
    this.settings.hasValue() ? (this.settings.value()?.settings ?? []) : [],
  );
  protected readonly lastRestartError = computed(() =>
    this.settings.hasValue() ? this.settings.value()?.lastRestartError : undefined,
  );
  /** The settings a search matches: label, key or description, in the console's language. */
  private readonly matches = computed(() => {
    const q = this.query().trim().toLowerCase();
    return this.all().filter((s) =>
      `${this.label(s)}\n${s.name}\n${this.doc(s)}`.toLowerCase().includes(q),
    );
  });
  protected readonly matchCount = computed(() => this.matches().length);
  protected readonly pending = computed(() =>
    this.all().filter((s) => s.pendingValue !== undefined && s.pendingValue !== null),
  );
  /** Categories in use, each with its number of settings (of matches while searching). */
  protected readonly categories = computed(() => {
    const counted = this.searching() ? this.matches() : this.all();
    return [...CATEGORIES, { id: 'other' as const, icon: 'more' as const }]
      .filter((c) => this.all().some((s) => tabOf(s.name) === c.id))
      .map((c) => ({
        id: c.id,
        icon: c.icon,
        count: counted.filter((s) => tabOf(s.name) === c.id).length,
        pending: this.pending().some((s) => tabOf(s.name) === c.id),
      }));
  });
  /** What the content shows: the groups of the open category, or the matches of every one. */
  protected readonly sections = computed<Section[]>(() => {
    const searching = this.searching();
    const out: Section[] = [];
    const order: [TabId, GroupId][] = [
      ...CATEGORIES.flatMap((c) => c.groups.map(([g]): [TabId, GroupId] => [c.id, g])),
      ['other', 'other'],
    ];
    const list = searching
      ? this.matches()
      : this.all().filter((s) => tabOf(s.name) === this.tab());
    for (const [tab, group] of order) {
      const settings = list.filter((s) => {
        const p = placeOf(s.name);
        return p.tab === tab && p.group === group;
      });
      if (settings.length)
        out.push({
          key: `${tab}-${group}`,
          title: searching
            ? `${this.tabLabel(tab)} · ${this.groupLabel(group)}`
            : this.groupLabel(group),
          settings,
        });
    }
    return out;
  });
  protected readonly dirtyNames = computed(() => {
    const drafts = this.drafts();
    return this.all()
      .filter(
        (s) => s.name in drafts && !same(s, toToml(s.kind as Kind, drafts[s.name]), configured(s)),
      )
      .map((s) => s.name);
  });
  protected readonly anyInvalid = computed(() =>
    this.all().some((s) => s.name in this.drafts() && this.invalid(s)),
  );

  constructor() {
    inject(DestroyRef).onDestroy(() => (this.destroyed = true));
  }

  /** Route guard: leaving the Settings area with unsaved changes asks first. */
  canLeave(): boolean | Promise<boolean> {
    if (this.dirtyNames().length === 0) return true;
    return confirm(this.dialog, {
      title: $localize`:@@settings.leaveTitle:Leave without saving?`,
      message: $localize`:@@settings.leaveMessage:The changes you have not saved will be lost.`,
      confirmLabel: $localize`:@@settings.leaveConfirm:Leave`,
    });
  }

  protected onUnload(event: BeforeUnloadEvent): void {
    if (this.dirtyNames().length) event.preventDefault();
  }

  /** "/" moves to the search field unless the user is typing somewhere. */
  protected onKey(event: KeyboardEvent): void {
    const t = event.target as HTMLElement | null;
    if (event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey) return;
    if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
    event.preventDefault();
    this.searchBox()?.nativeElement.focus();
  }

  protected tabLabel(t: TabId): string {
    switch (t) {
      case 'general':
        return $localize`:@@settings.tabGeneral:General`;
      case 'network':
        return $localize`:@@settings.tabNetwork:Network and TLS`;
      case 'access':
        return $localize`:@@settings.tabAccess:Access and security`;
      case 'limits':
        return $localize`:@@settings.tabLimits:Request limits`;
      case 'audit':
        return $localize`:@@settings.tabAudit:Audit`;
      case 'storage':
        return $localize`:@@settings.tabStorage:Storage`;
      case 'cluster':
        return $localize`:@@settings.tabCluster:Cluster`;
      case 'backup':
        return $localize`:@@settings.tabBackup:Backup`;
      default:
        return $localize`:@@settings.tabOther:Other`;
    }
  }

  protected groupLabel(g: GroupId): string {
    switch (g) {
      case 'node':
        return $localize`:@@settings.groupNode:Node`;
      case 'logging':
        return $localize`:@@settings.groupLogging:Logging`;
      case 'listeners':
        return $localize`:@@settings.groupListeners:Listeners`;
      case 'security':
        return $localize`:@@settings.groupSecurity:Security`;
      case 'certificates':
        return $localize`:@@settings.groupCertificates:Certificates`;
      case 'sessions':
      case 'limitsSessions':
        return $localize`:@@settings.groupSessions:Sessions`;
      case 'credentials':
        return $localize`:@@settings.groupCredentials:Credentials`;
      case 'lockout':
        return $localize`:@@settings.groupLockout:Account lockout`;
      case 'limitsGeneral':
        return $localize`:@@settings.tabGeneral:General`;
      case 'limitsSignIn':
        return $localize`:@@settings.groupSignIn:Sign-in`;
      case 'limitsRequests':
        return $localize`:@@settings.groupRequests:Requests`;
      case 'limitsAdmin':
        return $localize`:@@settings.groupAdmin:Administration`;
      case 'audit':
        return $localize`:@@settings.groupAudit:Audit log`;
      case 'engine':
        return $localize`:@@settings.groupEngine:Engine`;
      case 'encryption':
        return $localize`:@@settings.groupEncryption:Encryption at rest`;
      case 'retention':
        return $localize`:@@settings.groupRetention:Retention and expiry`;
      case 'import':
        return $localize`:@@settings.groupImport:Import`;
      case 'membership':
        return $localize`:@@settings.groupMembership:Membership`;
      case 'ranges':
        return $localize`:@@settings.groupRanges:Ranges`;
      case 'replication':
        return $localize`:@@settings.groupReplication:Replication`;
      case 'xdc':
        return $localize`:@@settings.groupXdc:Cross-datacenter replication`;
      case 'backup':
        return $localize`:@@settings.tabBackup:Backup`;
      default:
        return $localize`:@@settings.tabOther:Other`;
    }
  }

  protected unitLabel(s: Setting): string {
    switch (unitOf(s.name)) {
      case 'seconds':
        return $localize`:@@settings.unitSeconds:seconds`;
      case 'millis':
        return $localize`:@@settings.unitMillis:milliseconds`;
      case 'bytes':
        return $localize`:@@settings.unitBytes:bytes`;
      case 'perMin':
        return $localize`:@@settings.unitPerMin:per minute`;
      case 'perSec':
        return $localize`:@@settings.unitPerSec:per second`;
      default:
        return '';
    }
  }

  protected human(s: Setting, text: string): string {
    return readable(unitOf(s.name), text, this.locale);
  }

  protected isDirty(s: Setting): boolean {
    return this.dirtyNames().includes(s.name);
  }

  protected lockReason(s: Setting): string {
    if (!this.canEdit) return $localize`:@@settings.lockedRole:Read only for your role.`;
    switch (s.locked) {
      case 'table':
        return $localize`:@@settings.lockedTable:Set it in rustegon.toml.`;
      case 'no_config_file':
        return $localize`:@@settings.lockedNoFile:The database has no configuration file the console may change.`;
      case 'environment':
        return $localize`:@@settings.lockedEnv:Set by an environment variable or a --set option, which take precedence over the file.`;
      case 'manual':
        return $localize`:@@settings.lockedManual:Change it in rustegon.toml by hand: it needs files moved or re-encrypted.`;
      default:
        return '';
    }
  }

  protected secret(s: Setting): boolean {
    return isSecret(s);
  }

  protected editable(s: Setting): boolean {
    return this.canEdit && !s.locked && !isSecret(s);
  }

  protected same(s: Setting, a: string, b: string): boolean {
    return same(s, a, b);
  }

  protected fieldId(s: Setting): string {
    return `set-${s.name.replace(/[^a-z0-9_-]/gi, '-')}`;
  }

  protected configuredValue(s: Setting): string {
    return configured(s);
  }

  /** The form text of `s`: its draft, else its configured value. */
  protected text(s: Setting): string {
    return this.drafts()[s.name] ?? fromToml(s.kind as Kind, configured(s));
  }

  protected toTomlOf(s: Setting): string {
    return toToml(s.kind as Kind, this.text(s));
  }

  protected defaultText(s: Setting): string {
    return fromToml(s.kind as Kind, s.defaultValue);
  }

  protected setText(s: Setting, text: string): void {
    this.drafts.update((d) => ({ ...d, [s.name]: text }));
  }

  protected invalid(s: Setting): boolean {
    if (s.kind !== 'integer') return false;
    const t = this.text(s).trim();
    if (!/^-?\d+$/.test(t)) return true;
    const n = Number(t);
    return (s.min != null && n < s.min) || (s.max != null && n > s.max);
  }

  protected resetLabel(name: string): string {
    name = settingText(name)?.label ?? name;
    return $localize`:@@settings.useDefaultLabel:Use the default of ${name}:name:`;
  }

  protected label(s: Setting): string {
    return settingText(s.name)?.label ?? s.name;
  }

  protected doc(s: Setting): string {
    return settingText(s.name)?.doc ?? s.description;
  }

  protected discard(): void {
    this.drafts.set({});
    this.mutation.error.set(null);
  }

  protected async save(): Promise<void> {
    const names = this.dirtyNames();
    if (names.length === 0 || this.anyInvalid()) return;
    const byName = new Map(this.all().map((s) => [s.name, s]));
    const sent = this.drafts();
    const values: Record<string, string> = {};
    for (const n of names) {
      const s = byName.get(n);
      if (s) values[n] = toToml(s.kind as Kind, this.drafts()[n]);
    }
    const needsRestart = names.some((n) => byName.get(n)?.runtimeMutable === false);
    const ok = await this.mutation.run(
      () => this.api.request('patch', '/api/v1/settings', { body: { values } }),
      needsRestart
        ? $localize`:@@settings.savedRestart:Settings saved. Some apply after the database restarts.`
        : $localize`:@@settings.saved:Settings saved.`,
    );
    if (ok) {
      // Keep what was typed while the save was under way.
      this.drafts.update((d) =>
        Object.fromEntries(Object.entries(d).filter(([k, v]) => sent[k] !== v)),
      );
      this.settings.reload();
    }
  }

  protected async restart(): Promise<void> {
    if (
      !(await confirm(this.dialog, {
        title: $localize`:@@settings.restartTitle:Restart the database?`,
        message: $localize`:@@settings.restartMessage:The database stops for a few seconds and starts again with the saved settings. Requests in progress are completed first.`,
        confirmLabel: $localize`:@@settings.restartConfirm:Restart`,
      }))
    )
      return;
    const ok = await this.mutation.run(
      () => this.api.request('post', '/api/v1/node/restart', {}),
      $localize`:@@settings.restartStarted:Restarting the database.`,
    );
    if (!ok) return;
    this.phase.set('restarting');
    // The node answers before it stops: "ready" means restarted only after a "not ready".
    let wentDown = false;
    for (let i = 0; i < RESTART_POLLS && !this.destroyed; i++) {
      await this.wait();
      let ready: boolean;
      try {
        await this.api.get('/api/v1/health/ready', { skipAuthRedirect: true });
        ready = true;
      } catch {
        ready = false;
      }
      if (!ready) wentDown = true;
      else if (wentDown) {
        this.phase.set('idle');
        this.settings.reload();
        void this.notify.announce($localize`:@@settings.restarted:The database restarted.`);
        return;
      }
    }
    if (!this.destroyed) this.phase.set('lost');
  }
}
