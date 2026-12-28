import { TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { render, screen } from '@testing-library/angular';
import userEvent from '@testing-library/user-event';
import { ApiClient } from '../../api/api-client';
import { SessionService } from '../../core/session.service';
import { ChangePasswordPage } from '../login/change-password.page';
import { turnkeyNode, WelcomePage } from './welcome.page';

const setting = (name: string, value: string) => ({ name, value });
const TURNKEY = {
  settings: [
    setting('listen.grpc', '"127.0.0.1:7700"'),
    setting('listen.http', '"127.0.0.1:7780"'),
    setting('security.tls', 'false'),
    setting('security.turnkey_admin', 'true'),
    setting('storage.encryption', '"none"'),
  ],
};

describe('S02 first run (PD-785 (a), FR-INS-004)', () => {
  it('tc_ins_004_shows_what_the_installer_set_up_and_continues_to_the_return_url', async () => {
    const api = { get: vi.fn().mockResolvedValue(TURNKEY) };
    await render(WelcomePage, {
      providers: [provideRouter([]), { provide: ApiClient, useValue: api }],
      inputs: { returnUrl: '/data' },
    });
    expect(await screen.findByText('127.0.0.1:7780')).toBeTruthy();
    expect(screen.getByText('127.0.0.1:7700')).toBeTruthy();
    expect(screen.getAllByText('Off')).toHaveLength(2);
    expect(screen.getByText(/Only this computer can connect/)).toBeTruthy();
    expect(screen.getByText('rustegon://admin:<password>@localhost:7700/<database>')).toBeTruthy();
    const router = TestBed.inject(Router);
    const go = vi.spyOn(router, 'navigateByUrl').mockResolvedValue(true);
    await userEvent.click(screen.getByRole('button', { name: 'Continue' }));
    expect(go).toHaveBeenCalledWith('/data');
  });

  it('tc_ins_004_a_turnkey_node_is_told_by_its_setting_and_an_unreadable_list_is_not_one', async () => {
    const of = (get: ReturnType<typeof vi.fn>) => turnkeyNode({ get } as unknown as ApiClient);
    expect(await of(vi.fn().mockResolvedValue(TURNKEY))).toBe(true);
    expect(
      await of(
        vi.fn().mockResolvedValue({ settings: [setting('security.turnkey_admin', 'false')] }),
      ),
    ).toBe(false);
    expect(await of(vi.fn().mockRejectedValue(new Error('403')))).toBe(false);
  });

  async function changePassword(mustChange: boolean, settings: unknown) {
    const session = {
      mustChangePassword: () => mustChange,
      changePassword: vi.fn().mockResolvedValue(undefined),
    };
    const api = { get: vi.fn().mockResolvedValue(settings) };
    await render(ChangePasswordPage, {
      providers: [
        provideRouter([]),
        { provide: SessionService, useValue: session },
        { provide: ApiClient, useValue: api },
      ],
      inputs: { returnUrl: '/data' },
    });
    const router = TestBed.inject(Router);
    const navigate = vi.spyOn(router, 'navigate').mockResolvedValue(true);
    const navigateByUrl = vi.spyOn(router, 'navigateByUrl').mockResolvedValue(true);
    await userEvent.type(screen.getByLabelText('Current password'), 'admin');
    await userEvent.type(screen.getByLabelText('New password'), 'Next-Passw0rd-2026');
    await userEvent.type(screen.getByLabelText('Repeat the new password'), 'Next-Passw0rd-2026');
    await userEvent.click(screen.getByRole('button', { name: 'Change password' }));
    return { navigate, navigateByUrl };
  }

  it('tc_ins_004_the_turnkey_first_sign_in_continues_on_the_first_run_page', async () => {
    const { navigate, navigateByUrl } = await changePassword(true, TURNKEY);
    expect(navigate).toHaveBeenCalledWith(['/welcome'], { queryParams: { returnUrl: '/data' } });
    expect(navigateByUrl).not.toHaveBeenCalled();
  });

  it('tc_ins_004_other_password_changes_go_straight_back', async () => {
    const voluntary = await changePassword(false, TURNKEY);
    expect(voluntary.navigateByUrl).toHaveBeenCalledWith('/data');
    expect(voluntary.navigate).not.toHaveBeenCalled();
  });
});
