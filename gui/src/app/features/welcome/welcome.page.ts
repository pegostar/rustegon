import {
  ChangeDetectionStrategy,
  Component,
  computed,
  inject,
  input,
  resource,
} from '@angular/core';
import { Router, RouterLink } from '@angular/router';
import { ApiClient } from '../../api/api-client';
import { ErrorPanel } from '../../shared/error-panel';
import { Icon } from '../../shared/icon';
import { Skeleton } from '../../shared/skeleton';
import { safeReturnUrl } from '../login/login.page';

/** A setting's value as shown: the TOML text without a string's quotes. */
function plain(value: string | undefined): string {
  return (value ?? '').replace(/^"(.*)"$/, '$1');
}

/**
 * Whether this node was set up by an installer's turnkey initialization (ADR-036:
 * `security.turnkey_admin`). False when the settings cannot be read (a user without the right).
 */
export async function turnkeyNode(api: ApiClient): Promise<boolean> {
  try {
    const { settings } = await api.get('/api/v1/settings');
    return settings.some((s) => s.name === 'security.turnkey_admin' && s.value === 'true');
  } catch {
    return false;
  }
}

/**
 * S02 first run (PD-785 (a), FR-INS-004, windows.md §11): shown once, after the forced password
 * change of a turnkey node's first sign-in. What the installer configured, how to go further,
 * the driver connection string; "Continue" goes where the user was heading.
 */
@Component({
  selector: 'rg-welcome-page',
  imports: [ErrorPanel, Icon, RouterLink, Skeleton],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="rg-stack rg-stagger">
      <header class="rg-page-header rg-hero">
        <div class="rg-hero-title">
          <span class="rg-page-icon"><rg-icon name="check" /></span>
          <h1 i18n="@@welcome.heading">Your node is ready</h1>
        </div>
      </header>
      <p class="rg-muted" i18n="@@welcome.intro">
        The installer set this node up to be safe on this computer. Here is what it configured and
        how to go further.
      </p>

      <section class="rg-panel" aria-labelledby="welcome-setup">
        <h2 id="welcome-setup" i18n="@@welcome.setup">What the installer set up</h2>
        <rg-skeleton [loading]="settings.isLoading()">
          @if (settings.error(); as e) {
            <rg-error-panel [error]="e" (retry)="settings.reload()" />
          } @else if (values(); as v) {
            <dl class="welcome-facts">
              <dt i18n="@@welcome.http">Console and REST API</dt>
              <dd>
                <code>{{ v.http }}</code>
              </dd>
              <dt i18n="@@welcome.grpc">Drivers (gRPC)</dt>
              <dd>
                <code>{{ v.grpc }}</code>
              </dd>
              <dt i18n="@@welcome.tls">TLS</dt>
              <dd>
                @if (v.tls) {
                  <span i18n="@@welcome.on">On</span>
                } @else {
                  <span i18n="@@welcome.off">Off</span>
                }
              </dd>
              <dt i18n="@@welcome.encryption">Encryption at rest</dt>
              <dd>
                @if (v.encrypted) {
                  <span i18n="@@welcome.on">On</span>
                } @else {
                  <span i18n="@@welcome.off">Off</span>
                }
              </dd>
            </dl>
            @if (v.loopback) {
              <p i18n="@@welcome.loopback">
                Only this computer can connect: the listeners use the loopback address.
              </p>
            }
          }
        </rg-skeleton>
      </section>

      <section class="rg-panel" aria-labelledby="welcome-next">
        <h2 id="welcome-next" i18n="@@welcome.next">Next steps</h2>
        <h3 i18n="@@welcome.hostsHeading">Serve other hosts</h3>
        <p i18n="@@welcome.hosts">
          Turn on TLS and set the listen addresses, then restart the node. Without TLS, other hosts
          would send passwords and data in plain text.
        </p>
        <a routerLink="/settings/network" i18n="@@welcome.networkLink">Open the network settings</a>
        <h3 i18n="@@welcome.encryptionHeading">Encryption at rest</h3>
        <p i18n="@@welcome.encryptionText">
          It is set by the storage encryption settings; read the security guide before changing them
          on a node that holds data.
        </p>
        <a routerLink="/settings/storage" i18n="@@welcome.storageLink">Open the storage settings</a>
        <h3 i18n="@@welcome.driverHeading">Connect a driver</h3>
        <p i18n="@@welcome.driver">Use this connection string, with your password and database:</p>
        <rg-skeleton [loading]="settings.isLoading()" [lines]="1">
          @if (values(); as v) {
            <pre><code>{{ v.connection }}</code></pre>
          }
        </rg-skeleton>
      </section>

      <div>
        <button class="btn btn-primary" type="button" (click)="continue()">
          <span i18n="@@welcome.continue">Continue</span>
        </button>
      </div>
    </div>
  `,
  styles: `
    .welcome-facts {
      display: grid;
      grid-template-columns: max-content 1fr;
      gap: 0.5rem 1.5rem;
      margin: 0 0 1rem;
    }
    .welcome-facts dd {
      margin: 0;
    }
    h3 {
      margin-top: 1.25rem;
      font-size: 1rem;
    }
    pre {
      margin: 0;
      white-space: pre-wrap;
      word-break: break-all;
    }
  `,
})
export class WelcomePage {
  readonly returnUrl = input<string>();
  private readonly api = inject(ApiClient);
  private readonly router = inject(Router);
  protected readonly settings = resource({ loader: () => this.api.get('/api/v1/settings') });
  protected readonly values = computed(() => {
    const list = this.settings.value()?.settings;
    if (!list) return undefined;
    const of = (name: string) => plain(list.find((s) => s.name === name)?.value);
    const grpc = of('listen.grpc');
    const http = of('listen.http');
    const encryption = of('storage.encryption');
    const tls = of('security.tls') === 'true';
    // Drivers reach the node on this computer at the gRPC listener's port.
    const port = grpc.slice(grpc.lastIndexOf(':') + 1) || '7700';
    return {
      grpc,
      http,
      tls,
      encrypted: encryption !== '' && encryption !== 'none',
      loopback: [grpc, http].every((a) => a.startsWith('127.') || a.startsWith('[::1]')),
      connection:
        `rustegon://admin:<password>@localhost:${port}/<database>` +
        (tls ? '?tls=true&tlsCaFile=ca.crt' : ''),
    };
  });

  protected continue(): void {
    void this.router.navigateByUrl(safeReturnUrl(this.returnUrl()));
  }
}
