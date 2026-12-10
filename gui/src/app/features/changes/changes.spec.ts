import { provideRouter } from '@angular/router';
import { render, screen, waitFor } from '@testing-library/angular';
import userEvent from '@testing-library/user-event';
import { ApiClient } from '../../api/api-client';
import { ApiError } from '../../api/api-error';
import { SessionStore } from '../../core/session-store';
import { Dialogs } from '../../shared/dialog';
import { WEB_SOCKET } from './change-socket';
import { ChangesPage } from './changes.page';
import { behindMs, SubscriptionsPage, toRow } from './subscriptions.page';

/** The part of WebSocket the console uses, driven by the test. */
class FakeSocket {
  sent: Record<string, unknown>[] = [];
  closed = false;
  onopen: (() => void) | null = null;
  onmessage: ((m: { data: string }) => void) | null = null;
  onclose: (() => void) | null = null;
  constructor(readonly url: string) {}
  send(text: string): void {
    this.sent.push(JSON.parse(text) as Record<string, unknown>);
  }
  close(): void {
    this.closed = true;
  }
  frame(f: object): void {
    this.onmessage?.({ data: JSON.stringify(f) });
  }
}

const event = (id: number, token: string) => ({
  type: 'event',
  id: '1',
  payload: {
    event: {
      op: 'update',
      database: 'shop',
      collection: 'orders',
      key: id,
      commitTs: { wallNs: '1767225600000000000', logical: 0 },
      updateDescription: { updated: { status: 'paid' }, removed: ['tmp'] },
      reason: 'user',
      resumeToken: token,
    },
  },
});

describe('S13 live changes', () => {
  let sockets: FakeSocket[];

  async function setup() {
    sockets = [];
    const api = {
      get: vi.fn((path: string) =>
        Promise.resolve(
          path === '/api/v1/databases'
            ? { databases: [{ name: 'shop' }] }
            : { collections: [{ name: 'orders' }] },
        ),
      ),
    };
    document.cookie = 'rgn_csrf=tok%3D1';
    await render(ChangesPage, {
      providers: [
        provideRouter([]),
        { provide: ApiClient, useValue: api },
        {
          provide: WEB_SOCKET,
          useValue: (url: string) => {
            const s = new FakeSocket(url);
            sockets.push(s);
            return s;
          },
        },
      ],
    });
    expect(await screen.findByText('Changes of orders')).toBeTruthy();
  }

  it('tc_gui_009_subscribes_with_the_csrf_token_and_shows_events', async () => {
    await setup();
    expect(screen.getByText('Not watching')).toBeTruthy();
    await userEvent.type(
      screen.getByLabelText('Filter (optional RGQL expression)'),
      "op = 'update'",
    );
    await userEvent.click(screen.getByRole('button', { name: 'Watch from now' }));
    expect(sockets).toHaveLength(1);
    expect(sockets[0].url).toMatch(/^ws:\/\/.+\/api\/v1\/ws$/);
    expect(screen.getByText('Connecting…')).toBeTruthy();
    sockets[0].onopen?.();
    expect(sockets[0].sent).toEqual([
      {
        id: '1',
        type: 'subscribe',
        topic: 'changes:shop.orders',
        payload: { filter: "op = 'update'", fullDocument: false, resumeToken: null },
        csrf: 'tok=1',
      },
    ]);
    sockets[0].frame({ type: 'subscribed', id: '1', topic: 'changes:shop.orders' });
    expect(await screen.findByText('Live')).toBeTruthy();
    sockets[0].frame(event(7, 'T1'));
    expect(await screen.findByText('{"status":"paid"} −tmp')).toBeTruthy();
    expect(screen.getByText('2026-01-01T00:00:00.000Z')).toBeTruthy();
    await userEvent.click(screen.getByText('update'));
    expect(await screen.findByText('Change event')).toBeTruthy();
  });

  it('tc_gui_009_pause_closes_the_stream_and_resume_continues_after_the_last_token', async () => {
    await setup();
    await userEvent.click(screen.getByRole('button', { name: 'Watch from now' }));
    sockets[0].onopen?.();
    sockets[0].frame({ type: 'subscribed', id: '1' });
    sockets[0].frame(event(1, 'T1'));
    // A checkpoint after the event moves the position without adding a row.
    sockets[0].frame({
      type: 'event',
      id: '1',
      payload: { resolved: { resolvedTs: { wallNs: '1', logical: 0 }, resumeToken: 'T2' } },
    });
    await userEvent.click(await screen.findByRole('button', { name: 'Pause' }));
    expect(sockets[0].closed).toBe(true);
    expect(screen.getByText('Paused')).toBeTruthy();
    // Nothing arrives from a closed stream, also when its close event fires late.
    sockets[0].onclose?.();
    expect(screen.queryByRole('alert')).toBeNull();

    await userEvent.click(screen.getByRole('button', { name: 'Resume' }));
    expect(sockets).toHaveLength(2);
    sockets[1].onopen?.();
    expect(sockets[1].sent[0]['payload']).toEqual({
      filter: null,
      fullDocument: false,
      resumeToken: 'T2',
    });
    // The rows received before the pause stay.
    expect(screen.getByText('{"status":"paid"} −tmp')).toBeTruthy();
  });

  it('tc_gui_009_shows_the_error_of_a_refused_stream_and_of_a_lost_connection', async () => {
    await setup();
    await userEvent.click(screen.getByRole('button', { name: 'Watch from now' }));
    sockets[0].onopen?.();
    sockets[0].frame({
      type: 'error',
      id: '1',
      payload: {
        error: {
          code: 4002,
          name: 'Unauthorized',
          message: 'no change_stream',
          retryable: false,
          details: {},
          traceId: 'tr',
        },
      },
    });
    expect(await screen.findByText('RGN-4002')).toBeTruthy();
    expect(screen.getByText('Stopped')).toBeTruthy();
    expect(sockets[0].closed).toBe(true);
    // Refused before anything was received: nothing to resume after.
    expect(screen.queryByRole('button', { name: 'Resume' })).toBeNull();

    await userEvent.click(screen.getByRole('button', { name: 'Watch from now' }));
    sockets[1].onopen?.();
    sockets[1].frame({ type: 'subscribed', id: '1' });
    sockets[1].frame(event(1, 'T1'));
    sockets[1].onclose?.();
    expect(await screen.findByText(/connection to the server was closed/)).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Resume' })).toBeTruthy();
  });
});

const sub = (name: string, wallNs: string) => ({
  name,
  database: 'shop',
  collection: 'orders',
  filter: "op = 'insert'",
  fullDocument: false,
  fullDocumentBeforeChange: false,
  mode: 'concurrent' as const,
  partitions: 2,
  ackTimeoutMs: 60000,
  batchMax: 4096,
  frontiers: [
    { timestamp: { wallNs, logical: 0 }, resumeToken: 'a' },
    { timestamp: { wallNs: '9000000000', logical: 0 }, resumeToken: 'b' },
  ],
  createdAtUnixMs: 0,
});

describe('S13 subscriptions', () => {
  it('tc_gui_009_backlog_is_the_age_of_the_oldest_frontier', () => {
    expect(behindMs(sub('s', '4000000000'), 10_000)).toBe(6000);
    expect(behindMs(sub('s', '20000000000'), 10_000)).toBe(1000);
    expect(behindMs({ ...sub('s', '1'), frontiers: [] }, 10_000)).toBe(0);
    expect(toRow(sub('s', '4000000000'), 10_000)).toEqual({
      name: 's',
      scope: 'shop.orders',
      filter: "op = 'insert'",
      mode: 'concurrent × 2',
      behind: '6.0 s',
      created: '1970-01-01T00:00:00.000Z',
    });
  });

  let api: { get: ReturnType<typeof vi.fn>; request: ReturnType<typeof vi.fn> };

  async function setup(list: () => Promise<unknown>, roles = [{ role: 'root' }]) {
    api = { get: vi.fn(list), request: vi.fn().mockResolvedValue({}) };
    const r = await render(SubscriptionsPage, {
      providers: [
        provideRouter([]),
        { provide: ApiClient, useValue: api },
        { provide: Dialogs, useValue: { open: () => Promise.resolve(true) } },
      ],
    });
    r.fixture.debugElement.injector
      .get(SessionStore)
      .user.set({ user: 'u', roles, mechanism: 'password', expiresAtUnixMs: 0 } as never);
    return r;
  }

  it('tc_gui_009_shows_the_empty_state', async () => {
    await setup(() => Promise.resolve({ subscriptions: [] }));
    expect(await screen.findByText('No subscriptions')).toBeTruthy();
  });

  it('tc_gui_009_shows_the_error_panel', async () => {
    await setup(() =>
      Promise.reject(new ApiError(403, 4002, 'Unauthorized', 'no', false, {}, 't')),
    );
    expect(await screen.findByText('RGN-4002')).toBeTruthy();
  });

  it('tc_gui_009_lists_subscriptions_and_deletes_one', async () => {
    await setup(() => Promise.resolve({ subscriptions: [sub('billing', '1')] }));
    expect(await screen.findByText('billing')).toBeTruthy();
    expect(screen.getByText('shop.orders')).toBeTruthy();
    expect(screen.getByText('concurrent × 2')).toBeTruthy();
    await userEvent.click(screen.getByText('billing'));
    expect(await screen.findByText('Subscription billing')).toBeTruthy();
    await userEvent.click(screen.getByRole('button', { name: 'Delete subscription' }));
    await waitFor(() =>
      expect(api.request).toHaveBeenCalledWith('delete', '/api/v1/subscriptions/{name}', {
        path: { name: 'billing' },
      }),
    );
  });

  it('tc_gui_009_validates_and_creates_a_subscription', async () => {
    await setup(() => Promise.resolve({ subscriptions: [] }));
    await userEvent.click(await screen.findByRole('button', { name: 'Create subscription' }));
    await userEvent.type(screen.getByLabelText('Collection'), 'orders');
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(screen.getByText('Enter a name of 1 to 128 bytes.')).toBeTruthy();
    expect(screen.getByText('A collection needs its database.')).toBeTruthy();
    expect(api.request).not.toHaveBeenCalled();

    await userEvent.type(screen.getByLabelText('Name'), 'billing');
    await userEvent.type(screen.getByLabelText('Database'), 'shop');
    await userEvent.click(screen.getByLabelText(/^Concurrent/));
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(api.request).toHaveBeenCalledWith('post', '/api/v1/subscriptions', {
      body: {
        name: 'billing',
        database: 'shop',
        collection: 'orders',
        filter: null,
        mode: 'concurrent',
        partitions: 8,
      },
    });
  });

  it('tc_gui_009_a_user_without_subscription_manage_cannot_create', async () => {
    await setup(() => Promise.resolve({ subscriptions: [] }), [{ role: 'read_write' }]);
    expect(await screen.findByText('No subscriptions')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Create subscription' })).toBeNull();
  });
});
