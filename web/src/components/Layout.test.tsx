import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { api, MeResponse } from '../api/client';
import { AuthProvider } from '../auth/AuthContext';
import { AppLayout } from './Layout';

function makeMe(uiMode: 'operator' | 'tree'): MeResponse {
  return {
    user: {
      username: uiMode === 'operator' ? 'helpdesk1' : 'adminuser',
      display_name: uiMode === 'operator' ? 'Help Desk' : 'Alex Admin',
      email: 'user@lab.local',
      dn: 'CN=user,OU=IT,DC=lab,DC=local',
      auth_method: 'ldap',
      groups: [uiMode === 'operator' ? 'LDAPForge-Helpdesk' : 'LDAPForge-Admins'],
    },
    policy: {
      matched_roles: [uiMode === 'operator' ? 'helpdesk' : 'admin'],
      ui_mode: uiMode,
      capabilities: {
        users: ['read', 'create', 'update'],
        groups: ['read'],
        ous: uiMode === 'tree' ? ['read'] : [],
        rbac: uiMode === 'tree' ? ['read'] : [],
      },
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
      group_kinds: ['ad_group'],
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
        user_private_group: true,
        uid_min: 10000,
        uid_max: 20000,
        gid_min: 20001,
        gid_max: 30000,
        default_gid: 10000,
        default_shell: '/bin/bash',
        home_dir_template: '/home/{{.Username}}',
      },
    },
  };
}

function renderLayout(me: MeResponse) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(['me'], me);
  vi.spyOn(api, 'me').mockResolvedValue(me);

  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={['/']}>
        <AuthProvider>
          <Routes>
            <Route path="/" element={<AppLayout />}>
              <Route index element={<div>Home</div>} />
            </Route>
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('AppLayout', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('does not render a create-user link in the sidebar in operator mode even with users.create capability', async () => {
    renderLayout(makeMe('operator'));

    const nav = await screen.findByRole('navigation');
    const links = within(nav).getAllByRole('link');
    const hrefs = links.map((l) => l.getAttribute('href'));

    expect(hrefs).toEqual(['/', '/users', '/groups']);
    expect(within(nav).queryByRole('link', { name: /New User/i })).not.toBeInTheDocument();
  });

  it('renders tree-mode navigation links without a create-user link in the sidebar', async () => {
    renderLayout(makeMe('tree'));

    const nav = await screen.findByRole('navigation');
    const links = within(nav).getAllByRole('link');
    const hrefs = links.map((l) => l.getAttribute('href'));

    expect(hrefs).toEqual(['/', '/ous', '/users', '/groups', '/roles']);
    expect(within(nav).queryByRole('link', { name: /New User/i })).not.toBeInTheDocument();
  });
});
