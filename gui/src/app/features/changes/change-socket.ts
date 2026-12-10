import { InjectionToken } from '@angular/core';
import { ApiError } from '../../api/api-error';
import type { components } from '../../api/schema';

export type ChangeEvent = components['schemas']['ChangeEventJson'];
export type WatchOptions = components['schemas']['WsWatchOptions'];
type ServerFrame = components['schemas']['WsServerFrame'];

/** Opens a WebSocket; unit tests provide a fake. */
export const WEB_SOCKET = new InjectionToken<(url: string) => WebSocket>('WEB_SOCKET', {
  factory: () => (url) => new WebSocket(url),
});

export interface WatchHandlers {
  /** The server accepted the stream. */
  subscribed(): void;
  event(e: ChangeEvent): void;
  /** The position to resume after: of the last event or of a later checkpoint. */
  token(resumeToken: string): void;
  /** The stream ended: an error frame, or the connection went away. */
  failed(e: ApiError): void;
}

/** The readable double-submit cookie of protocol.md §4, sent as `csrf` in the first frame. */
function csrfCookie(): string {
  const m = /(?:^|;\s*)rgn_csrf=([^;]*)/.exec(document.cookie);
  return m ? decodeURIComponent(m[1]) : '';
}

/**
 * One change stream over `GET /api/v1/ws` (protocol.md §4.1, PD-355): one connection per
 * stream, authenticated by the session cookie the browser sends with the upgrade. Returns the
 * function that ends it; after that no handler is called.
 */
export function watchChanges(
  open: (url: string) => WebSocket,
  topic: string,
  options: WatchOptions,
  handlers: WatchHandlers,
): () => void {
  const ws = open(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/api/v1/ws`);
  let done = false;
  const fail = (e: ApiError): void => {
    if (done) return;
    done = true;
    ws.close();
    handlers.failed(e);
  };
  ws.onopen = () =>
    ws.send(
      JSON.stringify({ id: '1', type: 'subscribe', topic, payload: options, csrf: csrfCookie() }),
    );
  ws.onmessage = (m: MessageEvent) => {
    if (done) return;
    let frame: ServerFrame;
    try {
      frame = JSON.parse(String(m.data)) as ServerFrame;
    } catch {
      return fail(new ApiError(0, 0, 'Client', 'malformed frame', false));
    }
    const p = frame.payload;
    if (frame.type === 'subscribed') handlers.subscribed();
    else if (frame.type === 'error') {
      const e = p?.error;
      fail(
        new ApiError(
          0,
          e?.code ?? 0,
          e?.name ?? 'Error',
          e?.message ?? '',
          e?.retryable ?? false,
          e?.details ?? {},
          e?.traceId ?? undefined,
        ),
      );
    } else if (p?.event) {
      handlers.event(p.event);
      handlers.token(p.event.resumeToken);
    } else if (p?.resolved) handlers.token(p.resolved.resumeToken);
  };
  ws.onclose = () =>
    fail(
      new ApiError(
        0,
        0,
        'Network',
        $localize`:@@changes.disconnected:The connection to the server was closed. Resume to continue after the last change received.`,
        true,
      ),
    );
  return () => {
    done = true;
    ws.close();
  };
}
