import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import i18n from '../i18n';
import { api, MeResponse } from '../api/client';
import { AuthProvider } from '../auth/AuthContext';
import { DashboardPage } from './DashboardPage';

function LocationEcho() {
  const loc = useLocation();
  return <div data-testid="location">{`${loc.pathname}${loc.search}`}</div>;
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
    capabilities: { users: ['read', 'create'], groups: ['read'], ous: ['read'], rbac: ['read'] },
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

function renderDashboard() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(['me'], sampleMe);
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={['/']}>
        <AuthProvider>
          <Routes>
            <Route path="/" element={<DashboardPage />} />
            <Route path="/users" element={<LocationEcho />} />
            <Route path="/groups" element={<LocationEcho />} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('DashboardPage', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(api, 'me').mockResolvedValue(sampleMe);
  });

  it('queries organization scope counts and renders clickable stat cards linking to filtered views', async () => {
    const user = userEvent.setup();
    const listUsersSpy = vi.spyOn(api, 'listUsers').mockResolvedValue({
      items: [
        {
          dn: 'CN=alice,OU=Employees,DC=lab,DC=local',
          id: 'alice-id',
          username: 'alice',
          cn: 'alice',
          display_name: 'Alice',
          given_name: 'Alice',
          sn: 'Smith',
          mail: 'alice@lab.local',
          telephone_number: '',
          title: '',
          department: '',
          company: '',
          description: '',
          ou: 'OU=Employees,DC=lab,DC=local',
          enabled: true,
          locked: false,
          password_never_expires: false,
          must_change_password: false,
          protected: false,
        },
        {
          dn: 'CN=bob,OU=Employees,DC=lab,DC=local',
          id: 'bob-id',
          username: 'bob',
          cn: 'bob',
          display_name: 'Bob',
          given_name: 'Bob',
          sn: 'Jones',
          mail: 'bob@lab.local',
          telephone_number: '',
          title: '',
          department: '',
          company: '',
          description: '',
          ou: 'OU=Employees,DC=lab,DC=local',
          enabled: false,
          locked: true,
          password_never_expires: false,
          must_change_password: false,
          protected: false,
        },
      ],
      total: 2,
      page: 1,
      page_size: 200,
      total_pages: 1,
    });
    const listGroupsSpy = vi.spyOn(api, 'listGroups').mockResolvedValue({
      items: [],
      total: 5,
      page: 1,
      page_size: 1,
      total_pages: 5,
    });

    renderDashboard();

    expect(await screen.findByRole('link', { name: /Total Users/i })).toHaveAttribute('href', '/users');
    expect(screen.getByRole('link', { name: /Active/i })).toHaveAttribute('href', '/users?status=enabled');
    expect(screen.getByRole('link', { name: /Disabled/i })).toHaveAttribute('href', '/users?status=disabled');
    expect(screen.getByRole('link', { name: /Locked/i })).toHaveAttribute('href', '/users?status=locked');
    expect(screen.getByRole('link', { name: /Groups/i })).toHaveAttribute('href', '/groups');

    expect(listUsersSpy).toHaveBeenCalledWith(expect.objectContaining({ scope: 'organization' }));
    expect(listGroupsSpy).toHaveBeenCalledWith(expect.objectContaining({ scope: 'organization' }));

    await user.click(screen.getByRole('link', { name: /Disabled/i }));
    expect(await screen.findByTestId('location')).toHaveTextContent('/users?status=disabled');
  });

  it('uses updated Russian labels on stat cards', async () => {
    await i18n.changeLanguage('ru');
    vi.spyOn(api, 'listUsers').mockResolvedValue({ items: [], total: 0, page: 1, page_size: 200, total_pages: 1 });
    vi.spyOn(api, 'listGroups').mockResolvedValue({ items: [], total: 0, page: 1, page_size: 1, total_pages: 1 });

    renderDashboard();

    expect(await screen.findByRole('link', { name: /Пользователей всего/i })).toHaveAttribute('href', '/users');
    expect(screen.getByRole('link', { name: /Активных/i })).toHaveAttribute('href', '/users?status=enabled');
    expect(screen.getByRole('link', { name: /Отключённых/i })).toHaveAttribute('href', '/users?status=disabled');
    expect(screen.getByRole('link', { name: /Заблокированных/i })).toHaveAttribute('href', '/users?status=locked');
    expect(screen.getByRole('link', { name: /Групп/i })).toHaveAttribute('href', '/groups');
  });

  it('renders multiple allowed_ous DNs on separate lines instead of comma-joining them', async () => {
    await i18n.changeLanguage('en');
    const multiOUMe: MeResponse = {
      ...sampleMe,
      policy: {
        ...sampleMe.policy,
        allowed_ous: ['OU=Users,OU=Org,DC=lab,DC=local', 'OU=Groups,OU=Org,DC=lab,DC=local'],
      },
    };
    vi.spyOn(api, 'me').mockResolvedValue(multiOUMe);
    vi.spyOn(api, 'listUsers').mockResolvedValue({ items: [], total: 0, page: 1, page_size: 200, total_pages: 1 });
    vi.spyOn(api, 'listGroups').mockResolvedValue({ items: [], total: 0, page: 1, page_size: 1, total_pages: 1 });

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    qc.setQueryData(['me'], multiOUMe);
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/']}>
          <AuthProvider>
            <Routes>
              <Route path="/" element={<DashboardPage />} />
            </Routes>
          </AuthProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const first = await screen.findByTitle('OU=Users,OU=Org,DC=lab,DC=local');
    const second = screen.getByTitle('OU=Groups,OU=Org,DC=lab,DC=local');
    expect(first.closest('div')).not.toBe(second.closest('div'));
  });
});
