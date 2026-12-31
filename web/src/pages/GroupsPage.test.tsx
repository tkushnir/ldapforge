import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { api, Group, MeResponse, PageResult } from '../api/client';
import { AuthProvider } from '../auth/AuthContext';
import { GroupsPage } from './GroupsPage';

function makeMe(groupKinds: string[] = ['ad_group']): MeResponse {
  return {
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
      capabilities: { users: ['read'], groups: ['read', 'create'], ous: ['read'], rbac: ['read'] },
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
      driver_name: groupKinds.length > 1 ? 'openldap' : 'samba-ad',
      supports_uac: true,
      supports_lockout: true,
      supports_account_expires: true,
      supports_must_change_password: true,
      supports_posix: true,
      posix_enabled: true,
      posix_auto_allocate: true,
      group_kinds: groupKinds,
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
        home_dir_template: '/home/{{.Username}}',
      },
    },
  };
}

const orgGroupsPage: PageResult<Group> = {
  items: [
    {
      dn: 'CN=All-Staff,OU=Groups,DC=lab,DC=local',
      id: 'all-staff-id',
      name: 'All-Staff',
      kind: 'ad_group',
      description: 'Organization staff',
      ou: 'OU=Groups,DC=lab,DC=local',
      protected: false,
      system: false,
      member_count: 12,
    },
  ],
  total: 1,
  page: 1,
  page_size: 25,
  total_pages: 1,
};

const systemGroupsPage: PageResult<Group> = {
  items: [
    {
      dn: 'CN=Domain Users,CN=Users,DC=lab,DC=local',
      id: 'domain-users-id',
      name: 'Domain Users',
      kind: 'ad_group',
      description: 'All domain users',
      ou: 'CN=Users,DC=lab,DC=local',
      protected: true,
      system: true,
      member_count: 42,
    },
  ],
  total: 1,
  page: 1,
  page_size: 25,
  total_pages: 1,
};

function renderGroupsPage(me: MeResponse, initialEntry = '/groups') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(['me'], me);
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <AuthProvider>
          <GroupsPage />
        </AuthProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('GroupsPage', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('defaults to organization groups and switches to system/all scope with Built-in badge', async () => {
    const user = userEvent.setup();
    const me = makeMe(['ad_group']);
    vi.spyOn(api, 'me').mockResolvedValue(me);
    const listSpy = vi
      .spyOn(api, 'listGroups')
      .mockImplementation(async (params) => (params.scope === 'system' ? systemGroupsPage : orgGroupsPage));

    renderGroupsPage(me);

    expect(await screen.findByText('All-Staff')).toBeInTheDocument();
    expect(listSpy).toHaveBeenCalledWith(expect.objectContaining({ scope: 'organization', page: 1 }));
    // Samba AD has a single group kind so only the Scope select is rendered.
    const scopeSelect = screen.getByRole('combobox');

    await user.selectOptions(scopeSelect, 'system');
    expect(await screen.findByText('Domain Users')).toBeInTheDocument();
    expect(within(screen.getByRole('table')).getByText('Built-in')).toBeInTheDocument();
    expect(listSpy).toHaveBeenCalledWith(expect.objectContaining({ scope: 'system', page: 1 }));
  });

  it('shows group kind filter when driver supports multiple group kinds (OpenLDAP)', async () => {
    const user = userEvent.setup();
    const me = makeMe(['groupOfNames', 'posixGroup']);
    vi.spyOn(api, 'me').mockResolvedValue(me);
    const listSpy = vi.spyOn(api, 'listGroups').mockResolvedValue(orgGroupsPage);

    renderGroupsPage(me);
    await screen.findByText('All-Staff');

    const selects = screen.getAllByRole('combobox');
    expect(selects).toHaveLength(2);
    await user.selectOptions(selects[1], 'posixGroup');

    await waitFor(() => {
      expect(listSpy).toHaveBeenCalledWith(expect.objectContaining({ scope: 'organization', kind: 'posixGroup' }));
    });
  });
});
