import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { api, MeResponse, User } from '../api/client';
import { AuthProvider } from '../auth/AuthContext';
import { CreateUserPage } from './CreateUserPage';

const upgMe: MeResponse = {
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
      user_private_group: true,
      uid_min: 10000,
      uid_max: 19999,
      gid_min: 20000,
      gid_max: 29999,
      default_gid: 10000,
      default_shell: '/bin/bash',
      home_dir_template: '/home/{{.Username}}',
    },
  },
};

const createdUser: User = {
  dn: 'CN=jdoe,OU=Employees,DC=lab,DC=local',
  id: 'jdoe-id',
  username: 'jdoe',
  cn: 'jdoe',
  display_name: 'jdoe',
  given_name: '',
  sn: '',
  mail: '',
  telephone_number: '',
  title: '',
  department: '',
  company: '',
  description: '',
  ou: 'OU=Employees,DC=lab,DC=local',
  enabled: true,
  locked: false,
  password_never_expires: false,
  must_change_password: true,
  protected: false,
};

function renderCreateUser() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(['me'], upgMe);
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={['/users/new']}>
        <Routes>
          <Route
            path="/users/new"
            element={
              <AuthProvider>
                <CreateUserPage />
              </AuthProvider>
            }
          />
          <Route path="/users/:id" element={<div>Created User Detail</div>} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('CreateUserPage POSIX User Private Group (UPG) flow', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(api, 'me').mockResolvedValue(upgMe);
    vi.spyOn(api, 'ouTree').mockResolvedValue({
      tree: [{ dn: 'OU=Employees,DC=lab,DC=local', id: 'ou-emp', name: 'Employees', parent_dn: 'DC=lab,DC=local', is_container: false, protected: false }],
    });
    vi.spyOn(api, 'listGroups').mockResolvedValue({ items: [], total: 0, page: 1, page_size: 200, total_pages: 1 });
  });

  it('defaults UPG checkbox from server config, blocks group GID collision, and submits user_private_group', async () => {
    const user = userEvent.setup();
    vi.spyOn(api, 'nextPOSIXID')
      .mockResolvedValueOnce({ type: 'uid', id: 10050 })
      .mockResolvedValueOnce({ type: 'uid', id: 10051 });
    vi.spyOn(api, 'checkPOSIXID')
      .mockResolvedValueOnce({ type: 'gid', id: 10050, unique: false })
      .mockResolvedValueOnce({ type: 'gid', id: 10051, unique: true });
    const createSpy = vi.spyOn(api, 'createUser').mockResolvedValue(createdUser);

    renderCreateUser();

    const upgCheckbox = (await screen.findByLabelText(/User Private Group \(GID = UID\)/i)) as HTMLInputElement;
    expect(upgCheckbox.checked).toBe(true);
    expect(screen.getByPlaceholderText('Same as UID (Auto)')).toBeDisabled();

    // Auto-allocate UID triggers group GID collision check when UPG is enabled and disables Create.
    await user.click(screen.getByTitle('Auto-allocate next free ID'));
    expect(await screen.findByText('ID is already used by an existing group!')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Create' })).toBeDisabled();

    // Re-allocate to a free ID (10051) -> available and Create becomes enabled.
    await user.click(screen.getByTitle('Auto-allocate next free ID'));
    expect(await screen.findByText('ID is available')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Create' })).toBeEnabled();

    // Fill required username & password and submit.
    const requiredTextInputs = Array.from(document.querySelectorAll('input[required]')) as HTMLInputElement[];
    await user.type(requiredTextInputs[0], 'jdoe');
    await user.type(requiredTextInputs[1], 'StrongPass123!');
    await user.click(screen.getByRole('button', { name: 'Create' }));

    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          username: 'jdoe',
          auto_allocate_posix: false,
          user_private_group: true,
          posix: expect.objectContaining({
            uid_number: 10051,
            gid_number: null,
          }),
        }),
      );
    });
    expect(await screen.findByText('Created User Detail')).toBeInTheDocument();
  });
});
