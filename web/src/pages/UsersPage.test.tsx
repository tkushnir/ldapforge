import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { api, MeResponse, PageResult, User } from '../api/client';
import { AuthProvider } from '../auth/AuthContext';
import { UsersPage } from './UsersPage';

function makeMe(overrides?: {
  posixEnabled?: boolean;
  canCreate?: boolean;
  visibleFields?: string[];
  supportsOtherMailbox?: boolean;
  supportsAvatar?: boolean;
  supportsTelegram?: boolean;
  otherMailboxLabel?: Record<string, string>;
}): MeResponse {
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
        users: overrides?.canCreate === false ? ['read'] : ['read', 'create'],
        groups: ['read'],
        ous: ['read'],
        rbac: ['read'],
      },
      allowed_ous: ['*'],
      default_user_ou: 'OU=Employees,DC=lab,DC=local',
      default_group_ou: 'OU=Groups,DC=lab,DC=local',
      allowed_groups: ['*'],
      denied_groups: [],
      visible_fields: overrides?.visibleFields ?? ['*'],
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
      posix_enabled: overrides?.posixEnabled ?? true,
      posix_auto_allocate: true,
      group_kinds: ['security'],
      supports_ou_tree: true,
      supports_archive_ou: true,
      supports_other_mailbox: overrides?.supportsOtherMailbox ?? true,
      supports_avatar: overrides?.supportsAvatar ?? true,
      supports_telegram: overrides?.supportsTelegram ?? false,
    },
    ui: overrides?.otherMailboxLabel
      ? { fields: { other_mailbox: { label: overrides.otherMailboxLabel } } }
      : undefined,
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
}

const sampleUsersPage: PageResult<User> = {
  items: [
    {
      dn: 'CN=alice,OU=Employees,DC=lab,DC=local',
      id: 'alice-id',
      username: 'alice',
      cn: 'alice',
      display_name: 'Alice Smith',
      given_name: 'Alice',
      sn: 'Smith',
      mail: 'alice@lab.local',
      other_mailbox: 'alice.backup@example.com',
      telephone_number: '+7-495-100-2000',
      mobile: '+7-999-100-2000',
      title: 'Engineer',
      department: 'IT',
      company: '',
      description: '',
      ou: 'OU=Employees,DC=lab,DC=local',
      enabled: true,
      locked: true,
      password_never_expires: false,
      must_change_password: false,
      protected: false,
      posix: { uid_number: 10001, gid_number: 10001 },
    },
  ],
  total: 1,
  page: 1,
  page_size: 25,
  total_pages: 1,
};

function renderUsersPage(initialEntry = '/users') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <AuthProvider>
          <UsersPage />
        </AuthProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('UsersPage', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    window.localStorage.clear();
  });

  it('defaults to organization scope, shows POSIX/status filters, and updates queries on filter change', async () => {
    const user = userEvent.setup();
    vi.spyOn(api, 'me').mockResolvedValue(makeMe({ posixEnabled: true, canCreate: true }));
    const listSpy = vi.spyOn(api, 'listUsers').mockResolvedValue(sampleUsersPage);

    renderUsersPage();

    expect(await screen.findByText('alice')).toBeInTheDocument();
    expect(listSpy).toHaveBeenCalledWith(expect.objectContaining({ scope: 'organization', status: '', page: 1 }));
    expect(screen.getByText('POSIX (UID/GID)')).toBeInTheDocument();
    expect(screen.getByText('10001 / 10001')).toBeInTheDocument();
    expect(within(screen.getByRole('table')).getByText('Locked')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Create User/i })).toHaveAttribute('href', '/users/new');

    const selects = screen.getAllByRole('combobox');
    expect(selects).toHaveLength(3);
    await user.selectOptions(selects[0], 'all');
    await waitFor(() => {
      expect(listSpy).toHaveBeenCalledWith(expect.objectContaining({ scope: 'all', page: 1 }));
    });

    await user.selectOptions(selects[2], 'with');
    await waitFor(() => {
      expect(listSpy).toHaveBeenCalledWith(expect.objectContaining({ scope: 'all', posix: 'with', page: 1 }));
    });
  });

  it('initializes status and scope filters from URL query parameters', async () => {
    vi.spyOn(api, 'me').mockResolvedValue(makeMe({ posixEnabled: false, canCreate: true }));
    const listSpy = vi.spyOn(api, 'listUsers').mockResolvedValue({
      ...sampleUsersPage,
      items: [{ ...sampleUsersPage.items[0], username: 'Guest', enabled: false, locked: false, system: true }],
    });

    renderUsersPage('/users?status=disabled&scope=system');

    expect(await screen.findByText('Guest')).toBeInTheDocument();
    expect(within(screen.getByRole('table')).getByText('Built-in')).toBeInTheDocument();
    expect(listSpy).toHaveBeenCalledWith(expect.objectContaining({ scope: 'system', status: 'disabled' }));
  });

  it('hides POSIX column/filter and Create User button for read-only / non-POSIX roles', async () => {
    vi.spyOn(api, 'me').mockResolvedValue(makeMe({ posixEnabled: false, canCreate: false, visibleFields: ['username', 'mail'] }));
    vi.spyOn(api, 'listUsers').mockResolvedValue(sampleUsersPage);

    renderUsersPage();

    expect(await screen.findByText('alice')).toBeInTheDocument();
    expect(screen.queryByText('POSIX (UID/GID)')).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /Create User/i })).not.toBeInTheDocument();
    expect(screen.getAllByRole('combobox')).toHaveLength(2);
  });

  it('opens collapsible Filters panel, filters by department, presence of otherMailbox/telephone/mobile, custom rules, and auto-reveals table columns', async () => {
    const user = userEvent.setup();
    vi.spyOn(api, 'me').mockResolvedValue(
      makeMe({
        posixEnabled: false,
        otherMailboxLabel: { en: 'Backup Email', ru: 'Резервный e-mail' },
      }),
    );
    const listSpy = vi.spyOn(api, 'listUsers').mockResolvedValue(sampleUsersPage);

    renderUsersPage();
    expect(await screen.findByText('alice')).toBeInTheDocument();

    // Default table hides Department / Phone / Mobile / Backup Email until filtered or pinned.
    const table = screen.getByRole('table');
    expect(within(table).queryByText('Department')).not.toBeInTheDocument();
    expect(within(table).queryByText('Backup Email')).not.toBeInTheDocument();

    // Open Filters panel.
    await user.click(screen.getByRole('button', { name: /Filters/i }));
    await user.type(screen.getByLabelText('Department'), 'IT');
    await user.selectOptions(screen.getByLabelText('Backup Email'), 'with');
    await user.selectOptions(screen.getByLabelText('Phone'), 'with');
    await user.selectOptions(screen.getByLabelText('Mobile Phone'), 'without');

    await waitFor(() => {
      expect(listSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          department: 'IT',
          has_other_mailbox: 'with',
          has_telephone: 'with',
          has_mobile: 'without',
        }),
      );
    });

    // Filtered fields automatically appear as table columns with their values and custom otherMailbox label!
    expect(within(table).getByText('Department')).toBeInTheDocument();
    expect(within(table).getByText('Backup Email')).toBeInTheDocument();
    expect(within(table).getByText('Phone')).toBeInTheDocument();
    expect(within(table).getByText('Mobile Phone')).toBeInTheDocument();
    expect(within(table).getByText('alice.backup@example.com')).toBeInTheDocument();
    expect(within(table).getByText('+7-495-100-2000')).toBeInTheDocument();

    // Add a generic rule (Job Title contains "Engineer") and verify API call & Job Title column.
    await user.selectOptions(screen.getByLabelText('Additional attribute filters'), 'title');
    await user.type(screen.getByPlaceholderText('Value...'), 'Engineer');
    await user.click(screen.getByRole('button', { name: 'Add filter' }));

    await waitFor(() => {
      expect(listSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          filters: ['title:contains:Engineer'],
        }),
      );
    });
    expect(within(table).getByText('Job Title')).toBeInTheDocument();

    // Reset filters clears all advanced filters and hides auto columns.
    await user.click(screen.getByRole('button', { name: 'Reset filters' }));
    await waitFor(() => {
      expect(within(table).queryByText('Department')).not.toBeInTheDocument();
      expect(within(table).queryByText('Backup Email')).not.toBeInTheDocument();
    });
  });

  it('initializes advanced filters from URL and hides filters/columns for non-visible RBAC fields', async () => {
    vi.spyOn(api, 'me').mockResolvedValue(
      makeMe({
        posixEnabled: false,
        visibleFields: ['username', 'displayName', 'mail', 'department'],
      }),
    );
    const listSpy = vi.spyOn(api, 'listUsers').mockResolvedValue(sampleUsersPage);

    // URL includes both allowed (department) and disallowed (has_mobile, filter=title:contains:Eng) params.
    renderUsersPage('/users?department=IT&has_mobile=without&filter=title:contains:Eng');

    expect(await screen.findByText('alice')).toBeInTheDocument();
    // Only RBAC-visible department is forwarded; hidden mobile and title are stripped!
    expect(listSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        department: 'IT',
        has_mobile: undefined,
        filters: undefined,
      }),
    );
    expect(screen.getByLabelText('Department')).toHaveValue('IT');
    expect(screen.queryByLabelText('Mobile Phone')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Phone')).not.toBeInTheDocument();
  });
});
