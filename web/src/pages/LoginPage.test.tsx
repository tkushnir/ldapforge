import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { api, APIError, MeResponse } from '../api/client';
import { LoginPage } from './LoginPage';

function renderLogin(initialEntry = '/login') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/" element={<div>Dashboard Home</div>} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return { ...view, qc };
}

const sampleMe: MeResponse = {
  user: {
    username: 'adminuser',
    display_name: 'Alex Admin',
    email: 'admin@lab.local',
    dn: 'CN=adminuser,OU=IT,DC=lab,DC=local',
    auth_method: 'ldap',
    groups: ['LDAPForge-Admins'],
  },
  policy: {
    matched_roles: ['admin'],
    ui_mode: 'tree',
    capabilities: { users: ['read'], groups: ['read'], ous: ['read'], rbac: ['read'] },
    allowed_ous: ['*'],
    default_user_ou: 'OU=Employees,DC=lab,DC=local',
    default_group_ou: 'OU=Groups,DC=lab,DC=local',
    allowed_groups: ['*'],
    denied_groups: [],
    visible_fields: ['*'],
    editable_fields: ['*'],
    required_fields: [],
  },
  capabilities: {
    driver_name: 'samba-ad',
    supports_uac: true,
    supports_lockout: true,
    supports_account_expires: true,
    supports_must_change_password: true,
    supports_posix: true,
    posix_enabled: true,
    posix_auto_allocate: true,
    group_kinds: ['security'],
    supports_ou_tree: true,
    supports_archive_ou: true,
  },
  directory: {
    base_dn: 'DC=lab,DC=local',
    user_base_dn: 'OU=Employees,DC=lab,DC=local',
    group_base_dn: 'OU=Groups,DC=lab,DC=local',
    archive_ou: 'OU=Disabled,DC=lab,DC=local',
    password_min_length: 12,
    posix: {
      mode: 'rfc2307',
      auto_allocate: true,
      user_private_group: false,
      uid_min: 10000,
      uid_max: 20000,
      gid_min: 20001,
      gid_max: 30000,
      default_gid: 10000,
      default_shell: '/bin/bash',
      home_dir_template: '/home/{{username}}',
    },
  },
};

describe('LoginPage', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('renders SSO and LDAP login options and maps query error codes', async () => {
    vi.spyOn(api, 'authConfig').mockResolvedValue({
      ldap_enabled: true,
      oidc_enabled: true,
      oidc_display_name: 'Authentik',
      driver: 'samba-ad',
      version: '0.2.0',
    });

    renderLogin('/login?error=no_role');

    expect(
      screen.getByText('Authenticated, but your account does not match any authorized role group.'),
    ).toBeInTheDocument();

    expect(await screen.findByRole('link', { name: /Sign in with Authentik/i })).toHaveAttribute(
      'href',
      '/api/v1/auth/oidc/login',
    );
    expect(screen.getByPlaceholderText('sAMAccountName or uid')).toBeInTheDocument();
    expect(screen.getByText('driver: samba-ad')).toBeInTheDocument();
    expect(screen.getByText('v0.2.0')).toBeInTheDocument();
  });

  it('submits LDAP credentials, shows localized errors on failure, and redirects on success', async () => {
    const user = userEvent.setup();
    vi.spyOn(api, 'authConfig').mockResolvedValue({
      ldap_enabled: true,
      oidc_enabled: false,
      oidc_display_name: '',
      driver: 'samba-ad',
      version: '0.2.0',
    });
    const loginSpy = vi
      .spyOn(api, 'login')
      .mockRejectedValueOnce(new APIError(429, 'rate_limited', 'rate limit exceeded'))
      .mockResolvedValueOnce(sampleMe);

    const { qc } = renderLogin();
    const usernameInput = await screen.findByPlaceholderText('sAMAccountName or uid');
    const passwordInput = document.querySelector('input[type="password"]') as HTMLInputElement;

    await user.type(usernameInput, 'adminuser');
    await user.type(passwordInput, 'WrongPass');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));

    expect(await screen.findByText('Too many login attempts. Please wait and try again.')).toBeInTheDocument();
    expect(loginSpy).toHaveBeenCalledWith('adminuser', 'WrongPass');

    await user.clear(passwordInput);
    await user.type(passwordInput, 'AdminPass123!');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));

    expect(await screen.findByText('Dashboard Home')).toBeInTheDocument();
    expect(qc.getQueryData(['me'])).toEqual(sampleMe);
  });

  it('toggles language between EN and RU and persists choice to localStorage', async () => {
    const user = userEvent.setup();
    vi.spyOn(api, 'authConfig').mockResolvedValue({
      ldap_enabled: true,
      oidc_enabled: false,
      oidc_display_name: '',
      driver: 'openldap',
      version: '0.2.0',
    });

    renderLogin();
    await screen.findByText('Sign in to LDAPForge');

    await user.click(screen.getByRole('button', { name: /EN/i }));
    await waitFor(() => {
      expect(screen.getByText('Вход в LDAPForge')).toBeInTheDocument();
    });
    expect(window.localStorage.getItem('ldapforge_lang')).toBe('ru');
  });
});
