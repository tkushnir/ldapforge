import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import i18n from '../i18n';
import { api, Group, MeResponse, User } from '../api/client';
import { AuthProvider } from '../auth/AuthContext';
import { GroupsPage } from './GroupsPage';
import { GroupDetailPage } from './GroupDetailPage';
import { UserDetailPage } from './UserDetailPage';

function makeADMe(): MeResponse {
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
      capabilities: {
        users: ['read', 'create', 'update', 'delete', 'manage_groups'],
        groups: ['read', 'create', 'update', 'delete', 'move', 'manage_members'],
        ous: ['read'],
        rbac: ['read'],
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
      supports_archive_ou: false,
      supports_ad_group_types: true,
      supports_nested_groups: true,
      supports_primary_group: true,
      supports_group_mail: true,
    },
    directory: {
      base_dn: 'DC=lab,DC=local',
      user_base_dn: 'OU=Employees,DC=lab,DC=local',
      group_base_dn: 'OU=Groups,DC=lab,DC=local',
      archive_ou: '',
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

const devsGroup: Group = {
  dn: 'CN=Developers,OU=Groups,DC=lab,DC=local',
  id: 'g-devs',
  name: 'Developers',
  kind: 'ad_group',
  description: 'Engineering team',
  mail: 'devs@lab.local',
  group_category: 'security',
  group_scope: 'global',
  ou: 'OU=Groups,DC=lab,DC=local',
  protected: false,
  system: false,
  member_count: 3,
  can_manage_members: true,
  can_update: true,
  can_delete: true,
  can_move: true,
  members: [
    {
      dn: 'CN=Backend,OU=Groups,DC=lab,DC=local',
      id: 'g-backend',
      username: 'Backend',
      display_name: 'Backend',
      object_type: 'group',
      group_category: 'security',
      group_scope: 'global',
    },
    {
      dn: 'CN=alice,OU=Employees,DC=lab,DC=local',
      id: 'u-alice',
      username: 'alice',
      display_name: 'Alice Smith',
      email: 'alice@lab.local',
      object_type: 'user',
    },
    {
      dn: 'CN=WS01,CN=Computers,DC=lab,DC=local',
      id: 'c-ws01',
      username: 'WS01$',
      display_name: 'WS01',
      object_type: 'computer',
    },
  ],
  primary_member_count: 105,
  primary_members_truncated: true,
  primary_members: [
    {
      dn: 'CN=bob,OU=Employees,DC=lab,DC=local',
      id: 'u-bob',
      username: 'bob',
      display_name: 'Bob Primary',
      object_type: 'user',
      is_primary: true,
    },
  ],
  member_of: [
    {
      dn: 'CN=Files-RW,OU=Groups,DC=lab,DC=local',
      id: 'g-files',
      name: 'Files-RW',
      kind: 'ad_group',
      group_category: 'security',
      group_scope: 'domain_local',
      can_manage_members: true,
    },
  ],
};

const dlGroup: Group = {
  dn: 'CN=Files-RW,OU=Groups,DC=lab,DC=local',
  id: 'g-files',
  name: 'Files-RW',
  kind: 'ad_group',
  description: 'File share access',
  group_category: 'security',
  group_scope: 'domain_local',
  ou: 'OU=Groups,DC=lab,DC=local',
  protected: false,
  system: false,
  member_count: 1,
  can_manage_members: true,
};

const universalGroup: Group = {
  dn: 'CN=All-Org,OU=Groups,DC=lab,DC=local',
  id: 'g-all-org',
  name: 'All-Org',
  kind: 'ad_group',
  description: 'Universal security group',
  group_category: 'security',
  group_scope: 'universal',
  ou: 'OU=Groups,DC=lab,DC=local',
  protected: false,
  system: false,
  member_count: 2,
  can_manage_members: true,
};

const distGroup: Group = {
  dn: 'CN=News,OU=Groups,DC=lab,DC=local',
  id: 'g-news',
  name: 'News',
  kind: 'ad_group',
  description: 'Newsletter',
  mail: 'news@lab.local',
  group_category: 'distribution',
  group_scope: 'universal',
  ou: 'OU=Groups,DC=lab,DC=local',
  protected: false,
  system: false,
  member_count: 4,
  can_manage_members: true,
};

const sampleUser: User = {
  dn: 'CN=alice,OU=Employees,DC=lab,DC=local',
  id: 'u-alice',
  username: 'alice',
  cn: 'alice',
  display_name: 'Alice Smith',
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
  primary_group_id: 513,
  primary_group: {
    dn: 'CN=Domain Users,CN=Users,DC=lab,DC=local',
    id: 'g-dom-users',
    name: 'Domain Users',
    kind: 'ad_group',
    group_category: 'security',
    group_scope: 'global',
    is_primary: true,
  },
  groups: [
    {
      dn: devsGroup.dn,
      id: devsGroup.id,
      name: devsGroup.name,
      kind: 'ad_group',
      group_category: 'security',
      group_scope: 'global',
      can_manage_members: true,
    },
  ],
};

function renderRoute(initialEntry: string) {
  const me = makeADMe();
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(['me'], me);
  vi.spyOn(api, 'me').mockResolvedValue(me);
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <Routes>
          <Route
            path="/groups"
            element={
              <AuthProvider>
                <GroupsPage />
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
          <Route
            path="/users/:id"
            element={
              <AuthProvider>
                <UserDetailPage />
              </AuthProvider>
            }
          />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('Advanced AD Group Management UI', () => {
  beforeEach(async () => {
    vi.restoreAllMocks();
    await i18n.changeLanguage('en');
    vi.spyOn(api, 'ouTree').mockResolvedValue({
      tree: [
        {
          dn: 'DC=lab,DC=local',
          id: 'ou-root',
          name: 'DC=lab,DC=local',
          parent_dn: '',
          is_container: true,
          protected: true,
          children: [
            {
              dn: 'OU=Groups,DC=lab,DC=local',
              id: 'ou-groups',
              name: 'Groups',
              parent_dn: 'DC=lab,DC=local',
              is_container: false,
              protected: false,
            },
            {
              dn: 'OU=Teams,DC=lab,DC=local',
              id: 'ou-teams',
              name: 'Teams',
              parent_dn: 'DC=lab,DC=local',
              is_container: false,
              protected: false,
            },
          ],
        },
      ],
    });
  });

  it('GroupsPage filters by AD category/scope, renders AD badges, and creates group with target_ou, category, scope, and mail', async () => {
    const user = userEvent.setup();
    const listSpy = vi.spyOn(api, 'listGroups').mockResolvedValue({
      items: [devsGroup, distGroup],
      total: 2,
      page: 1,
      page_size: 25,
      total_pages: 1,
    });
    const createSpy = vi.spyOn(api, 'createGroup').mockResolvedValue(distGroup);

    renderRoute('/groups');

    expect(await screen.findByText('Developers')).toBeInTheDocument();
    const table = screen.getByRole('table');
    expect(within(table).getByText('Security')).toBeInTheDocument();
    expect(within(table).getByText('Global')).toBeInTheDocument();
    expect(within(table).getByText('Distribution')).toBeInTheDocument();
    expect(within(table).getByText('Universal')).toBeInTheDocument();
    expect(within(table).getByText('news@lab.local')).toBeInTheDocument();

    // Filter by category and AD scope.
    await user.selectOptions(screen.getByLabelText('Group Category'), 'distribution');
    await user.selectOptions(screen.getByLabelText('Group Scope'), 'universal');
    await waitFor(() => {
      expect(listSpy).toHaveBeenCalledWith(
        expect.objectContaining({ category: 'distribution', group_scope: 'universal' }),
      );
    });

    // Open Create Group modal and submit Distribution / Universal / Target OU / Mail.
    await user.click(screen.getByRole('button', { name: 'Create Group' }));
    const modal = screen.getByRole('heading', { name: 'Create Group' }).closest('div')!.parentElement!;
    await user.type(within(modal).getAllByRole('textbox')[0], 'Marketing');
    await user.selectOptions(within(modal).getByLabelText('Target OU'), 'OU=Teams,DC=lab,DC=local');
    await user.selectOptions(within(modal).getByLabelText('Group Category'), 'distribution');
    await user.selectOptions(within(modal).getByLabelText('Group Scope'), 'universal');
    await user.type(within(modal).getByPlaceholderText('e.g. team@example.com'), 'mkt@lab.local');
    await user.click(within(modal).getByRole('button', { name: 'Create' }));

    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          name: 'Marketing',
          target_ou: 'OU=Teams,DC=lab,DC=local',
          group_category: 'distribution',
          group_scope: 'universal',
          mail: 'mkt@lab.local',
        }),
      );
    });
  });

  it('GroupDetailPage edits AD type/scope (disabling direct Global->Domain Local), shows typed & primary members, nested group picker, effective members, Member Of, and Move OU', async () => {
    const user = userEvent.setup();
    vi.spyOn(api, 'getGroup').mockResolvedValue(devsGroup);
    vi.spyOn(api, 'listUsers').mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20, total_pages: 1 });
    vi.spyOn(api, 'listGroups').mockResolvedValue({
      items: [
        devsGroup,
        dlGroup,
        universalGroup,
        {
          dn: 'CN=QA,OU=Groups,DC=lab,DC=local',
          id: 'g-qa',
          name: 'QA',
          kind: 'ad_group',
          description: '',
          group_category: 'security',
          group_scope: 'global',
          ou: 'OU=Groups,DC=lab,DC=local',
          protected: false,
          system: false,
          member_count: 0,
          can_manage_members: true,
        },
      ],
      total: 4,
      page: 1,
      page_size: 200,
      total_pages: 1,
      has_assignable_system_groups: false,
    });
    const updateSpy = vi.spyOn(api, 'updateGroup').mockResolvedValue({ ...devsGroup, group_scope: 'universal' });
    const addMemberSpy = vi.spyOn(api, 'addGroupMember').mockResolvedValue({ status: 'added' });
    const moveSpy = vi.spyOn(api, 'moveGroup').mockResolvedValue({ dn: 'CN=Developers,OU=Teams,DC=lab,DC=local', id: 'g-devs-moved' });
    const effSpy = vi.spyOn(api, 'listEffectiveGroupMembers').mockResolvedValue({
      items: [
        { dn: 'CN=alice,OU=Employees,DC=lab,DC=local', id: 'u-alice', username: 'alice', display_name: 'Alice Smith', object_type: 'user' },
        { dn: 'CN=charlie,OU=Employees,DC=lab,DC=local', id: 'u-charlie', username: 'charlie', display_name: 'Charlie Nested', object_type: 'user', is_inherited: true },
      ],
      total: 2,
      page: 1,
      page_size: 25,
      total_pages: 1,
    });

    renderRoute('/groups/g-devs');

    expect(await screen.findByText('Developers')).toBeInTheDocument();

    // Global group disables Domain Local option in scope select and shows conversion hint.
    const scopeSelect = screen.getByLabelText('Group Scope') as HTMLSelectElement;
    const dlOption = Array.from(scopeSelect.options).find((o) => o.value === 'domain_local')!;
    expect(dlOption.disabled).toBe(true);
    expect(screen.getByText(/Convert to Universal first/i)).toBeInTheDocument();

    // Convert Global -> Universal and save.
    await user.selectOptions(scopeSelect, 'universal');
    await user.click(screen.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith('g-devs', expect.objectContaining({ group_scope: 'universal', mail: 'devs@lab.local' }));
    });

    // Direct members render Group link (/groups/g-backend), User link (/users/u-alice), Computer badge (WS01$).
    expect(screen.getByRole('link', { name: 'Backend' })).toHaveAttribute('href', '/groups/g-backend');
    expect(screen.getByRole('link', { name: 'alice' })).toHaveAttribute('href', '/users/u-alice');
    expect(screen.getByText('WS01$')).toBeInTheDocument();
    expect(screen.getByText('Computer')).toBeInTheDocument();

    // Primary members section renders Bob Primary with Primary badge and truncation notice.
    expect(screen.getByText(/Primary Group Members/i)).toBeInTheDocument();
    expect(screen.getByText('bob')).toBeInTheDocument();
    expect(screen.getByText('Showing first 1 of 105 primary members.')).toBeInTheDocument();

    // Switch add picker to Nested Groups: Files-RW (Domain Local) disabled for Global parent, QA (Global) enabled.
    await user.click(screen.getByRole('button', { name: 'Nested Groups' }));
    const qaBtn = await screen.findByRole('button', { name: /QA\s*\(G\)/i });
    const dlBtn = screen.getByRole('button', { name: /Files-RW\s*\(DL\)/i });
    expect(dlBtn).toBeDisabled();
    expect(qaBtn).toBeEnabled();
    await user.click(qaBtn);
    await waitFor(() => {
      expect(addMemberSpy).toHaveBeenCalledWith('g-devs', 'CN=QA,OU=Groups,DC=lab,DC=local');
    });

    // Switch to Effective Members tab -> lazily fetches effective members and displays Inherited badge.
    await user.click(screen.getByRole('button', { name: 'Effective Members (Users)' }));
    expect(await screen.findByText('charlie')).toBeInTheDocument();
    expect(effSpy).toHaveBeenCalledWith('g-devs', { page: 1, page_size: 25 });
    expect(screen.getByText('Inherited')).toBeInTheDocument();

    // Member Of card lists Files-RW and allows adding to compatible parent group (All-Org).
    expect(screen.getByRole('link', { name: 'Files-RW' })).toHaveAttribute('href', '/groups/g-files');
    const parentSelect = screen.getByLabelText('Select parent group...') as HTMLSelectElement;
    await user.selectOptions(parentSelect, 'g-all-org');
    await user.click(parentSelect.parentElement!.querySelector('button')!);
    await waitFor(() => {
      expect(addMemberSpy).toHaveBeenCalledWith('g-all-org', devsGroup.dn);
    });

    // Move to OU card moves group to OU=Teams.
    await user.selectOptions(screen.getByLabelText('Move to another OU'), 'OU=Teams,DC=lab,DC=local');
    await user.click(screen.getByRole('button', { name: 'Move to another OU' }));
    await waitFor(() => {
      expect(moveSpy).toHaveBeenCalledWith('g-devs', 'OU=Teams,DC=lab,DC=local');
    });
  });

  it('UserDetailPage displays primaryGroupID and allows changing primary group only to eligible Global/Universal Security groups', async () => {
    const user = userEvent.setup();
    vi.spyOn(api, 'getUser').mockResolvedValue(sampleUser);
    vi.spyOn(api, 'listGroups').mockResolvedValue({
      items: [devsGroup, dlGroup, universalGroup, distGroup],
      total: 4,
      page: 1,
      page_size: 200,
      total_pages: 1,
      has_assignable_system_groups: false,
    });
    const setPrimarySpy = vi.spyOn(api, 'setUserPrimaryGroup').mockResolvedValue({
      ...sampleUser,
      primary_group_id: 1201,
      primary_group: {
        dn: universalGroup.dn,
        id: universalGroup.id,
        name: universalGroup.name,
        kind: 'ad_group',
        group_category: 'security',
        group_scope: 'universal',
        is_primary: true,
      },
    });

    renderRoute('/users/u-alice');

    expect(await screen.findByText('Alice Smith')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Domain Users' })).toHaveAttribute('href', '/groups/g-dom-users');
    expect(screen.getByText('Primary')).toBeInTheDocument();

    // Open inline primary group selector -> only Global/Universal Security groups appear (All-Org, Developers); Files-RW (DL) & News (Distribution) excluded!
    await user.click(screen.getByRole('button', { name: 'Change primary group' }));
    const pgSelect = screen.getByLabelText('Select new primary group...') as HTMLSelectElement;
    expect(Array.from(pgSelect.options).map((o) => o.text)).toEqual([
      'Select new primary group...',
      'All-Org',
      'Developers',
    ]);

    await user.selectOptions(pgSelect, universalGroup.dn);
    await user.click(screen.getByRole('button', { name: 'Apply' }));

    await waitFor(() => {
      expect(setPrimarySpy).toHaveBeenCalledWith('u-alice', universalGroup.dn);
    });
    expect(await screen.findByText('Primary group updated')).toBeInTheDocument();
  });
});
