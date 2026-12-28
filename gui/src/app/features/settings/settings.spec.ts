import { signal } from '@angular/core';
import { render, RenderResult, screen, within } from '@testing-library/angular';
import userEvent from '@testing-library/user-event';
import { ApiClient } from '../../api/api-client';
import { ApiError } from '../../api/api-error';
import { SessionStore } from '../../core/session-store';
import {
  fromToml,
  isSecret,
  placeOf,
  readable,
  RESTART_POLL_WAIT,
  SettingsPage,
  tabOf,
  toToml,
  tomlItems,
  unitOf,
} from './settings.page';

/** Every setting the console has a text for (setting-text.ts): each must land in a group. */
const KNOWN =
  `node.data_dir gui.enabled dev.allow_inline_secrets log.level log.dir log.max_file_size
  log.max_files log.stderr listen.grpc listen.http listen.shutdown_grace_secs
  listen.drain_delay_secs security.tls security.certs_dir security.cursor_token_key_file
  security.turnkey_admin tls.cert_file tls.key_file tls.ca_file tls.client_ca_file tls.client_cert
  tls.min_version tls.reload_poll_secs tls.watch_secs auth.scram_iterations
  auth.session_idle_timeout_gui_secs auth.session_idle_timeout_driver_secs
  auth.session_absolute_timeout_secs lockout.enabled lockout.max_failures lockout.window_secs
  lockout.lock_secs lockout.max_lock_secs lockout.max_tracked rate_limit.enabled
  rate_limit.auth_per_ip_per_min rate_limit.auth_per_ip_burst rate_limit.auth_per_user_per_min
  rate_limit.auth_per_user_burst rate_limit.session_per_user_per_min
  rate_limit.session_per_user_burst rate_limit.request_per_ip_per_sec
  rate_limit.request_per_ip_burst rate_limit.request_per_user_per_sec
  rate_limit.request_per_user_burst rate_limit.admin_per_user_per_min
  rate_limit.admin_per_user_burst rate_limit.max_buckets audit.enabled audit.sink audit.dir
  audit.max_file_size audit.max_files audit.data_writes storage.block_size
  storage.bottommost_zstd_level storage.block_cache_size storage.memtable_size storage.min_free_space
  storage.encryption
  storage.encryption_key_file storage.encryption_key_provider storage.encryption_key_env
  raft.log_segment_size backup.allowed_destinations backup.pitr backup.s3`.split(/\s+/);

const SETTINGS = [
  {
    name: 'auth.scram_iterations',
    value: '600000',
    defaultValue: '600000',
    description: 'PBKDF2 iterations.',
    runtimeMutable: true,
    kind: 'integer',
    min: 100000,
    max: 10000000,
  },
  {
    name: 'lockout.max_failures',
    value: '10',
    defaultValue: '10',
    description: 'Failures before a lock.',
    runtimeMutable: false,
    kind: 'integer',
    min: 1,
    max: 1000,
  },
  {
    name: 'log.level',
    value: '"info"',
    defaultValue: '"info"',
    description: 'Log level.',
    runtimeMutable: false,
    kind: 'enum',
    choices: ['debug', 'info', 'warn'],
  },
  {
    name: 'node.data_dir',
    value: "'C:\\data'",
    defaultValue: '"data"',
    description: 'Data directory.',
    runtimeMutable: false,
    kind: 'path',
    locked: 'manual',
  },
  {
    name: 'storage.encryption_key_env',
    value: '"‹redacted›"',
    defaultValue: '""',
    description: 'KEK variable.',
    runtimeMutable: false,
    kind: 'string',
    locked: 'secret',
  },
];

function setup(
  list: () => Promise<unknown>,
  roles = [{ role: 'root', resource: 'cluster' }],
  ready: () => Promise<unknown> = () => Promise.resolve({}),
  category = 'general',
) {
  const api = {
    get: vi.fn((path: string) => (path === '/api/v1/health/ready' ? ready() : list())),
    request: vi.fn<(...args: unknown[]) => Promise<unknown>>(() =>
      Promise.resolve({ settings: [] }),
    ),
  };
  const user = { user: 'admin', roles, mechanism: 'scram', expiresAtUnixMs: 0 };
  return render(SettingsPage, {
    inputs: { category },
    providers: [
      { provide: ApiClient, useValue: api },
      { provide: SessionStore, useValue: { user: signal(user) } },
      { provide: RESTART_POLL_WAIT, useValue: () => Promise.resolve() },
    ],
  }).then((v) => {
    view = v;
    return api;
  });
}

let view: RenderResult<SettingsPage>;

/** What the router does on `/settings/<id>`: the same page instance gets another category. */
async function open(category: string): Promise<void> {
  view.fixture.componentRef.setInput('category', category);
  await view.fixture.whenStable();
}

const groups = (): string[] =>
  screen.getAllByRole('heading', { level: 3 }).map((h) => h.textContent?.trim() ?? '');

describe('S17 settings page (PD-230)', () => {
  it('tc_gui_017_settings_helpers', () => {
    expect(tabOf('auth.scram_iterations')).toBe('access');
    expect(tabOf('listen.http')).toBe('network');
    expect(tabOf('backup.allowed_destinations')).toBe('backup');
    expect(tabOf('future.thing')).toBe('other');
    expect(toToml('string', 'a "b"')).toBe('"a \\"b\\""');
    expect(fromToml('string', '"a \\"b\\""')).toBe('a "b"');
    expect(fromToml('path', "'C:\\data'")).toBe('C:\\data');
    expect(toToml('path', 'C:\\data')).toBe('"C:\\\\data"');
    expect(toToml('integer', ' 7 ')).toBe('7');
    expect(tomlItems(`['/a', "/b"]`)).toEqual(['/a', '/b']);
    expect(fromToml('string_list', `['/a', "/b"]`)).toBe('/a, /b');
    expect(toToml('string_list', '/a, ,/b')).toBe('["/a", "/b"]');
    expect(isSecret(SETTINGS[4] as never)).toBe(true);
    expect(isSecret(SETTINGS[0] as never)).toBe(false);
  });

  it('tc_gui_017_every_known_setting_has_a_category_and_a_group', () => {
    expect(KNOWN.filter((k) => placeOf(k).tab === 'other')).toEqual([]);
    // The longest prefix wins: sessions are not "credentials", encryption is not "engine".
    expect(placeOf('auth.session_idle_timeout_gui_secs')).toEqual({
      tab: 'access',
      group: 'sessions',
    });
    expect(placeOf('auth.scram_iterations').group).toBe('credentials');
    expect(placeOf('storage.encryption_key_env').group).toBe('encryption');
    expect(placeOf('storage.block_size').group).toBe('engine');
    expect(placeOf('raft.log_segment_size')).toEqual({ tab: 'cluster', group: 'replication' });
    expect(placeOf('range.num_replicas')).toEqual({ tab: 'cluster', group: 'ranges' });
    expect(placeOf('ttl.interval_secs')).toEqual({ tab: 'storage', group: 'retention' });
    expect(unitOf('raft.tick_interval_ms')).toBe('millis');
    expect(unitOf('import.max_staging_bytes')).toBe('bytes');
    expect(placeOf('rate_limit.enabled').group).toBe('limitsGeneral');
    expect(placeOf('rate_limit.auth_per_ip_burst').group).toBe('limitsSignIn');
    expect(placeOf('future.thing')).toEqual({ tab: 'other', group: 'other' });
  });

  it('tc_gui_017_units_come_from_the_key_and_read_in_words', () => {
    expect(unitOf('lockout.window_secs')).toBe('seconds');
    expect(unitOf('audit.max_file_size')).toBe('bytes');
    expect(unitOf('rate_limit.auth_per_ip_per_min')).toBe('perMin');
    expect(unitOf('rate_limit.request_per_ip_per_sec')).toBe('perSec');
    expect(unitOf('log.level')).toBeUndefined();
    expect(readable('seconds', '7200', 'en')).toBe('2 hours');
    expect(readable('seconds', '5400', 'en')).toBe('1 hour 30 minutes');
    expect(readable('seconds', '86400', 'it')).toBe('1 giorno');
    expect(readable('seconds', '45', 'en')).toBe('');
    expect(readable('bytes', '67108864', 'en')).toBe('64 MiB');
    expect(readable('bytes', '1536', 'en')).toBe('1.5 KiB');
    expect(readable('bytes', '512', 'en')).toBe('');
    expect(readable('perMin', '30', 'en')).toBe('');
    expect(readable('seconds', 'abc', 'en')).toBe('');
  });

  it('tc_gui_017_settings_loading', async () => {
    await setup(() => new Promise(() => undefined));
    expect(screen.getByRole('status').textContent).toContain('Loading');
  });

  it('tc_gui_017_settings_error', async () => {
    await setup(() => Promise.reject(new ApiError(403, 4002, 'PermissionDenied', 'no', false)));
    expect(await screen.findByText('Insufficient privileges')).toBeTruthy();
  });

  it('tc_gui_017_settings_are_grouped_by_category_with_locked_ones_explained', async () => {
    await setup(() => Promise.resolve({ settings: SETTINGS }));
    const nav = await screen.findByRole('navigation', { name: 'Setting groups' });
    const links = within(nav).getAllByRole('link');
    expect(links.map((l) => l.getAttribute('href'))).toEqual([
      '/settings/general',
      '/settings/access',
      '/settings/storage',
    ]);
    // Each entry carries its number of settings; the open one is the current page.
    expect(links.map((l) => l.querySelector('.count')?.textContent)).toEqual(['2', '2', '1']);
    expect(links.map((l) => l.getAttribute('aria-current'))).toEqual(['page', null, null]);
    // General: the log level is a choice; the data directory is locked with its reason.
    expect(groups()).toEqual(['Node', 'Logging']);
    expect((screen.getByLabelText('Log level') as HTMLSelectElement).value).toBe('info');
    expect(screen.queryByLabelText('Data directory')).toBeNull();
    expect(screen.getByText(/Change it in rustegon.toml by hand/)).toBeTruthy();
    await open('access');
    expect(groups()).toEqual(['Credentials', 'Account lockout']);
    await open('storage');
    expect(groups()).toEqual(['Encryption at rest']);
    expect(await screen.findByText(/Secret: hidden/)).toBeTruthy();
    expect(document.body.textContent).not.toContain('‹redacted›');
  });

  it('tc_gui_017_search_spans_every_category', async () => {
    const timeout = {
      ...SETTINGS[0],
      name: 'lockout.window_secs',
      value: '900',
      defaultValue: '900',
      min: 1,
      max: 86400,
    };
    await setup(() => Promise.resolve({ settings: [...SETTINGS, timeout] }));
    const box = await screen.findByLabelText('Search all settings');
    // A seconds value shows its unit and reads in words.
    await open('access');
    expect(screen.getByText('seconds')).toBeTruthy();
    expect(screen.getByText('= 15 minutes')).toBeTruthy();
    await open('general');
    await userEvent.type(box, 'LOCKOUT');
    // Matches by label or key, whatever the open category; titles name the category too.
    expect(screen.getByRole('heading', { level: 2 }).textContent).toContain('Settings found: 2');
    expect(groups()).toEqual(['Access and security · Account lockout']);
    expect(screen.queryByLabelText('Log level')).toBeNull();
    await userEvent.clear(box);
    await userEvent.type(box, 'no such setting');
    expect(screen.getByText('No setting matches the search.')).toBeTruthy();
    await userEvent.clear(box);
    expect(screen.getByLabelText('Log level')).toBeTruthy();
  });

  it('tc_gui_017_settings_show_a_localized_label_and_fall_back_to_the_server_text', async () => {
    const future = { ...SETTINGS[0], name: 'future.thing', description: 'From the server.' };
    await setup(() => Promise.resolve({ settings: [SETTINGS[2], future] }));
    // Known setting: the console's label and description, with the key beside them (PD-231).
    expect(await screen.findByLabelText('Log level')).toBeTruthy();
    expect(screen.getByText('log.level')).toBeTruthy();
    expect(screen.getByText(/Log filter, for example/)).toBeTruthy();
    // A setting the console does not know yet: its key and the server's description.
    await open('other');
    expect(await screen.findByLabelText('future.thing')).toBeTruthy();
    expect(screen.getByText('From the server.')).toBeTruthy();
  });

  it('tc_gui_017_changes_are_saved_together_and_validated', async () => {
    const api = await setup(
      () => Promise.resolve({ settings: SETTINGS }),
      undefined,
      undefined,
      'access',
    );
    // The bar of unsaved changes appears with the first change.
    const iterations = await screen.findByLabelText('Password hashing iterations');
    expect(screen.queryByRole('button', { name: /^Save changes/ })).toBeNull();
    await userEvent.clear(iterations);
    await userEvent.type(iterations, '5');
    expect(screen.getByText(/Enter a whole number from 100000 to 10000000/)).toBeTruthy();
    const save = screen.getByRole('button', { name: /^Save changes/ });
    expect((save as HTMLButtonElement).disabled).toBe(true);
    await userEvent.clear(iterations);
    await userEvent.type(iterations, '700000');
    const failures = screen.getByLabelText('Failed logins before lockout');
    await userEvent.clear(failures);
    await userEvent.type(failures, '4');
    expect(screen.getByText('Unsaved changes: 2')).toBeTruthy();
    // Edits are kept while moving between categories, and saved together from any of them.
    await open('general');
    expect(screen.queryByLabelText('Password hashing iterations')).toBeNull();
    await userEvent.click(screen.getByRole('button', { name: 'Save changes (2)' }));
    expect(api.request).toHaveBeenCalledWith('patch', '/api/v1/settings', {
      body: { values: { 'auth.scram_iterations': '700000', 'lockout.max_failures': '4' } },
    });
  });

  it('tc_gui_017_pending_settings_offer_a_restart_that_waits_for_the_node', async () => {
    let down = true;
    const pending = SETTINGS.map((s) =>
      s.name === 'lockout.max_failures' ? { ...s, pendingValue: '4' } : s,
    );
    const api = await setup(
      () => Promise.resolve({ settings: pending }),
      undefined,
      () => {
        // Not ready once (stopping), then ready again.
        const was = down;
        down = false;
        return was ? Promise.reject(new Error('down')) : Promise.resolve({});
      },
    );
    const panel = await screen.findByRole('region', { name: 'Changes waiting for a restart' });
    expect(within(panel).getByText('lockout.max_failures')).toBeTruthy();
    await userEvent.click(within(panel).getByRole('button', { name: 'Restart the database' }));
    const dialog = await screen.findByRole('dialog');
    within(dialog).getByRole('button', { name: 'Restart' }).click();
    await vi.waitFor(() =>
      expect(api.request).toHaveBeenCalledWith('post', '/api/v1/node/restart', {}),
    );
    await vi.waitFor(() =>
      expect(api.get).toHaveBeenCalledWith('/api/v1/health/ready', { skipAuthRedirect: true }),
    );
    // Reloaded after the node answered again.
    await vi.waitFor(() =>
      expect(api.get.mock.calls.filter((c) => c[0] === '/api/v1/settings').length).toBe(2),
    );
  });

  it('tc_gui_017_failed_restart_is_reported', async () => {
    await setup(() =>
      Promise.resolve({ settings: SETTINGS, lastRestartError: 'audit I/O error on /x' }),
    );
    expect((await screen.findByRole('alert')).textContent).toContain('audit I/O error on /x');
  });

  it('tc_gui_017_read_only_without_cluster_manage', async () => {
    await setup(
      () => Promise.resolve({ settings: SETTINGS }),
      [{ role: 'monitor', resource: 'cluster' }],
    );
    await screen.findByRole('navigation', { name: 'Setting groups' });
    expect(screen.queryByLabelText('Log level')).toBeNull();
    expect(screen.queryByRole('button', { name: /^Save changes/ })).toBeNull();
    expect(screen.getAllByText(/Read only for your role/).length).toBeGreaterThan(0);
  });
});
