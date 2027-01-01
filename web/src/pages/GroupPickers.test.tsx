import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import i18n from '../i18n';
import { api, Group, MeResponse, User } from '../api/client';
import { AuthProvider } from '../auth/AuthContext';
import { CreateUserPage } from './CreateUserPage';
import { GroupDetailPage } from './GroupDetailPage';
import { UserDetailPage } from './UserDetailPage';

const orgGroup: Group = {
  dn: 'CN=Developers,OU=Groups,DC=lab,DC=local',
  id: 'g-devs',
  name: 'Developers',
  kind: 'ad_group',
  description: 'Engineering team',
  ou: 'OU=Groups,DC=lab,DC=local',
  member_count: 5,
  protected: false,
  system: false,
  can_manage_members: true,
};

const sysGroup: Group = {
  dn: 'CN=Backup Operators,CN=Builtin,DC=lab,DC=local',
  id: 'g-backup',
  name: 'Backup Operators',
  kind: 'ad_group',
  description: 'Built-in backup role',
  ou: 'CN=Builtin,DC=lab,DC=local',
  member_count: 1,
  protected: true,
  system: true,
  can_manage_members: true,
};

function makeMe(uiMode: 'tree' | 'operator'): MeResponse {
  return {
    user: {
      username: uiMode === 'tree' ? 'adminuser' : 'hrop',
      display_name: uiMode === 'tree' ? 'Alex Admin' : 'HR Operator',
      email: 'user@lab.local',
      dn: 'CN=user,OU=IT,DC=lab,DC=local',
      auth_method: 'ldap',
      groups: [uiMode === 'tree' ? 'LDAPForge-Admins' : 'HR-Operators'],
    },
    policy: {
      matched_roles: [uiMode === 'tree' ? 'admin' : 'hr-operator'],
      ui_mode: uiMode,
      capabilities: {
        users: ['read', 'create', 'update', 'manage_groups'],
        groups: ['read', 'update', 'delete', 'manage_members'],
        ous: uiMode === 'tree' ? ['read'] : [],
        rbac: [],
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
      posix_auto_allocate: false,
      group_kinds: ['ad_group'],
      supports_ou_tree: true,
      supports_archive_ou: false,
    },
    directory: {
      base_dn: 'DC=lab,DC=local',
      user_base_dn: 'OU=Employees,DC=lab,DC=local',
      group_base_dn: 'OU=Groups,DC=lab,DC=local',
      archive_ou: '',
      password_min_length: 12,
      posix: {
        mode: 'disabled',
        auto_allocate: false,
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

const sampleUser: User = {
  dn: 'CN=jdoe,OU=Employees,DC=lab,DC=local',
  id: 'u-jdoe',
  username: 'jdoe',
  cn: 'jdoe',
  display_name: 'John Doe',
  given_name: 'John',
  sn: 'Doe',
  mail: 'jdoe@lab.local',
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
  groups: [
    {
      dn: 'CN=Staff,OU=Groups,DC=lab,DC=local',
      id: 'g-staff',
      name: 'Staff',
      can_manage_members: true,
    },
    {
      dn: 'CN=Domain Users,CN=Users,DC=lab,DC=local',
      id: 'g-domain-users',
      name: 'Domain Users',
      can_manage_members: false,
    },
  ],
};

function renderPage(uiMode: 'tree' | 'operator', route: '/users/new' | '/users/u-jdoe' | '/groups/g-1') {
  const me = makeMe(uiMode);
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(['me'], me);
  vi.spyOn(api, 'me').mockResolvedValue(me);
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[route]}>
        <Routes>
          <Route
            path="/users/new"
            element={
              <AuthProvider>
                <CreateUserPage />
              </AuthProvider>
            }
          />
          <Route
            path="/users/:id"
            element={
              <AuthProvider>
                <UserDetailPage />
              </AuthProvider>
            }
          />
          <Route
            path="/groups/:id"
            element={
              <AuthProvider>
                <GroupDetailPage />
              </AuthProvider>
            }
          />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('Group pickers scope filtering and system-group toggle', () => {
  beforeEach(async () => {
    vi.restoreAllMocks();
    await i18n.changeLanguage('en');
    vi.spyOn(api, 'ouTree').mockResolvedValue({
      tree: [{ dn: 'OU=Employees,DC=lab,DC=local', id: 'ou-emp', name: 'Employees', parent_dn: 'DC=lab,DC=local', is_container: false, protected: false }],
    });
  });

  it('CreateUserPage defaults to scope=organization, toggles system groups in tree mode, sorts them last, and deselects hidden system groups on uncheck', async () => {
    const user = userEvent.setup();
    const listGroupsSpy = vi.spyOn(api, 'listGroups').mockImplementation(async (params) => {
      if (params.scope === 'all') {
        // Deliberately return system group first to verify UI sorts org groups before system groups.
        return { items: [sysGroup, orgGroup], total: 2, page: 1, page_size: 200, total_pages: 1, has_assignable_system_groups: true };
      }
      return { items: [orgGroup], total: 1, page: 1, page_size: 200, total_pages: 1, has_assignable_system_groups: true };
    });
    const createSpy = vi.spyOn(api, 'createUser').mockResolvedValue(sampleUser);

    renderPage('tree', '/users/new');

    expect(await screen.findByText('Developers')).toBeInTheDocument();
    expect(screen.queryByText('Backup Operators')).not.toBeInTheDocument();
    expect(listGroupsSpy).toHaveBeenCalledWith({ assignable: true, scope: 'organization', page_size: 200 });

    // Enable system groups toggle -> fetches scope=all and marks system groups with Built-in badge.
    const toggle = screen.getByLabelText('Show built-in / system groups') as HTMLInputElement;
    expect(toggle.checked).toBe(false);
    await user.click(toggle);

    expect(await screen.findByText('Backup Operators')).toBeInTheDocument();
    expect(screen.getByText('Built-in')).toBeInTheDocument();
    expect(listGroupsSpy).toHaveBeenCalledWith({ assignable: true, scope: 'all', page_size: 200 });

    // Verify Developers appears before Backup Operators in the DOM.
    const devEl = screen.getByText('Developers');
    const sysEl = screen.getByText('Backup Operators');
    expect(devEl.compareDocumentPosition(sysEl) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();

    // Select both Developers and Backup Operators, then turn toggle OFF -> Backup Operators is deselected.
    await user.click(screen.getByLabelText(/Developers/i));
    await user.click(screen.getByLabelText(/Backup Operators/i));
    await user.click(toggle);

    await waitFor(() => {
      expect(screen.queryByText('Backup Operators')).not.toBeInTheDocument();
    });

    const requiredInputs = Array.from(document.querySelectorAll('input[required]')) as HTMLInputElement[];
    await user.type(requiredInputs[0], 'jdoe');
    await user.type(requiredInputs[1], 'StrongPass123!');
    await user.click(screen.getByRole('button', { name: 'Create' }));

    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          groups: [orgGroup.dn],
        }),
      );
    });
  });

  it('CreateUserPage keeps the system-group toggle accessible in tree mode when organization has 0 groups but assignable system groups exist', async () => {
    const user = userEvent.setup();
    vi.spyOn(api, 'listGroups').mockImplementation(async (params) => {
      if (params.scope === 'all') {
        return { items: [sysGroup], total: 1, page: 1, page_size: 200, total_pages: 1, has_assignable_system_groups: true };
      }
      return { items: [], total: 0, page: 1, page_size: 200, total_pages: 1, has_assignable_system_groups: true };
    });

    renderPage('tree', '/users/new');

    const toggle = await screen.findByLabelText('Show built-in / system groups');
    await user.click(toggle);
    expect(await screen.findByText('Backup Operators')).toBeInTheDocument();
  });

  it('hides the system-group toggle in tree mode on CreateUserPage and UserDetailPage when has_assignable_system_groups is false', async () => {
    vi.spyOn(api, 'listGroups').mockResolvedValue({
      items: [orgGroup],
      total: 1,
      page: 1,
      page_size: 200,
      total_pages: 1,
      has_assignable_system_groups: false,
    });
    vi.spyOn(api, 'getUser').mockResolvedValue(sampleUser);

    const { unmount } = renderPage('tree', '/users/new');
    expect(await screen.findByText('Developers')).toBeInTheDocument();
    expect(screen.queryByLabelText('Show built-in / system groups')).not.toBeInTheDocument();
    unmount();

    renderPage('tree', '/users/u-jdoe');
    expect(await screen.findByText('John Doe')).toBeInTheDocument();
    expect(await screen.findByRole('combobox')).toBeInTheDocument();
    expect(screen.queryByLabelText('Show built-in / system groups')).not.toBeInTheDocument();
  });

  it('CreateUserPage in operator mode hides the system-group toggle and only queries organization scope', async () => {
    const listGroupsSpy = vi.spyOn(api, 'listGroups').mockResolvedValue({
      items: [orgGroup],
      total: 1,
      page: 1,
      page_size: 200,
      total_pages: 1,
    });

    renderPage('operator', '/users/new');

    expect(await screen.findByText('Developers')).toBeInTheDocument();
    expect(screen.queryByLabelText('Show built-in / system groups')).not.toBeInTheDocument();
    expect(listGroupsSpy).toHaveBeenCalledWith({ assignable: true, scope: 'organization', page_size: 200 });
  });

  it('UserDetailPage defaults to scope=organization, toggles system groups in tree mode, resets hidden selection, and respects can_manage_members on group pills', async () => {
    const user = userEvent.setup();
    vi.spyOn(api, 'getUser').mockResolvedValue(sampleUser);
    const listGroupsSpy = vi.spyOn(api, 'listGroups').mockImplementation(async (params) => {
      if (params.scope === 'all') {
        return { items: [sysGroup, orgGroup], total: 2, page: 1, page_size: 200, total_pages: 1, has_assignable_system_groups: true };
      }
      return { items: [orgGroup], total: 1, page: 1, page_size: 200, total_pages: 1, has_assignable_system_groups: true };
    });

    renderPage('tree', '/users/u-jdoe');

    expect(await screen.findByText('John Doe')).toBeInTheDocument();
    expect(listGroupsSpy).toHaveBeenCalledWith({ assignable: true, scope: 'organization', page_size: 200 });

    // Current group pills: Staff (can_manage_members: true) has a remove button; Domain Users (false) does not.
    const staffPill = screen.getByRole('link', { name: 'Staff' }).parentElement!;
    const domainUsersPill = screen.getByRole('link', { name: 'Domain Users' }).parentElement!;
    expect(staffPill.querySelector('button')).not.toBeNull();
    expect(domainUsersPill.querySelector('button')).toBeNull();

    // Initially dropdown only has Developers (not Backup Operators).
    const select = (await screen.findByRole('combobox')) as HTMLSelectElement;
    expect(Array.from(select.options).map((o) => o.text)).toEqual(['Select a group...', 'Developers']);

    // Turn toggle ON -> Backup Operators appears last with (Built-in) suffix.
    const toggle = screen.getByLabelText('Show built-in / system groups');
    await user.click(toggle);
    await waitFor(() => {
      const currentSelect = screen.getByRole('combobox') as HTMLSelectElement;
      expect(Array.from(currentSelect.options).map((o) => o.text)).toEqual([
        'Select a group...',
        'Developers',
        'Backup Operators (Built-in)',
      ]);
    });

    // Select Backup Operators, then turn toggle OFF -> dropdown selection resets to ''.
    const activeSelect = screen.getByRole('combobox') as HTMLSelectElement;
    await user.selectOptions(activeSelect, sysGroup.dn);
    expect(activeSelect.value).toBe(sysGroup.dn);
    await user.click(toggle);
    await waitFor(() => {
      const nextSelect = screen.getByRole('combobox') as HTMLSelectElement;
      expect(nextSelect.value).toBe('');
      expect(Array.from(nextSelect.options).map((o) => o.text)).toEqual(['Select a group...', 'Developers']);
    });
  });

  it('UserDetailPage in operator mode hides system-group toggle and uses organization scope only', async () => {
    vi.spyOn(api, 'getUser').mockResolvedValue(sampleUser);
    const listGroupsSpy = vi.spyOn(api, 'listGroups').mockResolvedValue({
      items: [orgGroup],
      total: 1,
      page: 1,
      page_size: 200,
      total_pages: 1,
    });

    renderPage('operator', '/users/u-jdoe');

    expect(await screen.findByText('John Doe')).toBeInTheDocument();
    expect(screen.queryByLabelText('Show built-in / system groups')).not.toBeInTheDocument();
    expect(listGroupsSpy).toHaveBeenCalledWith({ assignable: true, scope: 'organization', page_size: 200 });
  });

  it('GroupDetailPage renders read-only metadata when can_update is false and editable controls when can_update is true', async () => {
    vi.spyOn(api, 'listUsers').mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20, total_pages: 1 });
    const getGroupSpy = vi
      .spyOn(api, 'getGroup')
      .mockResolvedValueOnce({
        ...sysGroup,
        id: 'g-1',
        gid_number: 10001,
        members: [],
        can_update: false,
        can_delete: false,
        can_manage_members: false,
      })
      .mockResolvedValueOnce({
        ...orgGroup,
        id: 'g-1',
        gid_number: 20001,
        members: [],
        can_update: true,
        can_delete: true,
        can_manage_members: true,
      });

    const { unmount } = renderPage('tree', '/groups/g-1');
    expect(await screen.findByText('Backup Operators')).toBeInTheDocument();
    const descInputRo = screen.getByDisplayValue('Built-in backup role') as HTMLInputElement;
    const gidInputRo = screen.getByDisplayValue('10001') as HTMLInputElement;
    expect(descInputRo).toBeDisabled();
    expect(gidInputRo).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Save changes' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete Group' })).not.toBeInTheDocument();
    unmount();

    renderPage('tree', '/groups/g-1');
    expect(await screen.findByText('Developers')).toBeInTheDocument();
    expect(getGroupSpy).toHaveBeenCalledTimes(2);
    expect(screen.getByDisplayValue('Engineering team')).toBeEnabled();
    expect(screen.getByDisplayValue('20001')).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Delete Group' })).toBeInTheDocument();
  });
});
