import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { api, MeResponse, User } from '../api/client';
import { AuthProvider } from '../auth/AuthContext';
import { CreateUserPage } from './CreateUserPage';
import { UserDetailPage } from './UserDetailPage';

function makeMe(opts: { supportsTelegram: boolean; supportsMiddleName?: boolean; posixEnabled?: boolean }): MeResponse {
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
      capabilities: { users: ['read', 'create', 'update'], groups: ['read'], ous: ['read'], rbac: ['read'] },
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
      supports_posix: Boolean(opts.posixEnabled),
      posix_enabled: Boolean(opts.posixEnabled),
      posix_auto_allocate: Boolean(opts.posixEnabled),
      group_kinds: ['ad_group'],
      supports_ou_tree: true,
      supports_archive_ou: false,
      supports_avatar: false,
      supports_telegram: opts.supportsTelegram,
      supports_middle_name: opts.supportsMiddleName ?? true,
    },
    directory: {
      base_dn: 'DC=lab,DC=local',
      user_base_dn: 'OU=Employees,DC=lab,DC=local',
      group_base_dn: 'OU=Groups,DC=lab,DC=local',
      archive_ou: '',
      password_min_length: 12,
      posix: {
        mode: opts.posixEnabled ? 'rfc2307' : 'disabled',
        auto_allocate: Boolean(opts.posixEnabled),
        user_private_group: false,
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
}

const sampleUser: User = {
  dn: 'CN=John Doe,OU=Employees,DC=lab,DC=local',
  id: 'u-jdoe',
  username: 'jdoe',
  cn: 'John Doe',
  display_name: 'John Doe',
  given_name: 'John',
  middle_name: 'Michael',
  sn: 'Doe',
  mail: 'jdoe@lab.local',
  telephone_number: '+1-555-0001',
  mobile: '+1-555-0100',
  title: 'Engineer',
  department: 'R&D',
  company: 'Acme Corp',
  l: 'Berlin',
  telegram: '@jdoe',
  description: '',
  ou: 'OU=Employees,DC=lab,DC=local',
  enabled: true,
  locked: false,
  password_never_expires: false,
  must_change_password: false,
  protected: false,
  groups: [],
  posix: {
    uid_number: 10001,
    gid_number: 10000,
    home_directory: '/home/jdoe',
    login_shell: '/bin/bash',
    gecos: 'John M. Doe',
  },
};

function renderWithRoute(initialPath: string, me: MeResponse) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(['me'], me);
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[initialPath]}>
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
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

function inputNextToLabel(labelText: string): HTMLInputElement {
  const label = screen.getByText(labelText, { selector: 'label' });
  const input = label.parentElement?.querySelector('input');
  if (!input) {
    throw new Error(`Input for label "${labelText}" not found`);
  }
  return input as HTMLInputElement;
}

describe('User profile fields (cn/name, middleName, mobile, company, l, telegram, gecos)', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(api, 'ouTree').mockResolvedValue({
      tree: [{ dn: 'OU=Employees,DC=lab,DC=local', id: 'ou-emp', name: 'Employees', parent_dn: 'DC=lab,DC=local', is_container: false, protected: false }],
    });
    vi.spyOn(api, 'listGroups').mockResolvedValue({ items: [], total: 0, page: 1, page_size: 200, total_pages: 1 });
  });

  it('submits cn, middle_name, mobile, company, l, telegram, and posix gecos on CreateUserPage', async () => {
    const user = userEvent.setup();
    const me = makeMe({ supportsTelegram: true, supportsMiddleName: true, posixEnabled: true });
    vi.spyOn(api, 'me').mockResolvedValue(me);
    const createSpy = vi.spyOn(api, 'createUser').mockResolvedValue(sampleUser);
    vi.spyOn(api, 'getUser').mockResolvedValue(sampleUser);

    renderWithRoute('/users/new', me);

    const requiredInputs = Array.from(document.querySelectorAll('input[required]')) as HTMLInputElement[];
    await user.type(requiredInputs[0], 'jdoe');
    await user.type(requiredInputs[1], 'StrongPass123!');
    await user.type(inputNextToLabel('Full Name (CN)'), 'John Doe');
    await user.type(inputNextToLabel('Middle Name'), 'Michael');
    await user.type(inputNextToLabel('Mobile Phone'), '+1-555-0100');
    await user.type(inputNextToLabel('Company'), 'Acme Corp');
    await user.type(inputNextToLabel('City'), 'Berlin');
    await user.type(inputNextToLabel('Telegram'), '@jdoe');
    await user.type(inputNextToLabel('GECOS'), 'John M. Doe');

    await user.click(screen.getByRole('button', { name: 'Create' }));

    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          username: 'jdoe',
          cn: 'John Doe',
          middle_name: 'Michael',
          mobile: '+1-555-0100',
          company: 'Acme Corp',
          l: 'Berlin',
          telegram: '@jdoe',
          posix: expect.objectContaining({ gecos: 'John M. Doe' }),
        }),
      );
    });
  });

  it('hides telegram and middleName when directory schema does not define them', async () => {
    const user = userEvent.setup();
    const me = makeMe({ supportsTelegram: false, supportsMiddleName: false, posixEnabled: false });
    vi.spyOn(api, 'me').mockResolvedValue(me);
    const userNoMiddle = { ...sampleUser, middle_name: '' };
    vi.spyOn(api, 'getUser').mockResolvedValue(userNoMiddle);
    const updateSpy = vi.spyOn(api, 'updateUser').mockResolvedValue(userNoMiddle);

    renderWithRoute('/users/u-jdoe', me);

    expect(await screen.findByText('John Doe')).toBeInTheDocument();
    expect(inputNextToLabel('Full Name (CN)').value).toBe('John Doe');
    expect(inputNextToLabel('Mobile Phone').value).toBe('+1-555-0100');
    expect(inputNextToLabel('Company').value).toBe('Acme Corp');
    expect(inputNextToLabel('City').value).toBe('Berlin');
    expect(screen.queryByText('Telegram', { selector: 'label' })).not.toBeInTheDocument();
    expect(screen.queryByText('Middle Name', { selector: 'label' })).not.toBeInTheDocument();

    await user.clear(inputNextToLabel('City'));
    await user.type(inputNextToLabel('City'), 'Munich');
    await user.click(screen.getAllByRole('button', { name: 'Save changes' })[0]);

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith(
        'u-jdoe',
        expect.objectContaining({
          cn: 'John Doe',
          mobile: '+1-555-0100',
          company: 'Acme Corp',
          l: 'Munich',
        }),
      );
    });
    expect(updateSpy.mock.calls[0][1]).not.toHaveProperty('telegram');
    expect(updateSpy.mock.calls[0][1]).not.toHaveProperty('middle_name');
  });

  it('edits cn (with ID redirect), middleName, telegram, and clears gecos on UserDetailPage', async () => {
    const user = userEvent.setup();
    const me = makeMe({ supportsTelegram: true, supportsMiddleName: true, posixEnabled: true });
    vi.spyOn(api, 'me').mockResolvedValue(me);
    const renamedUser: User = {
      ...sampleUser,
      id: 'u-jdoe-renamed',
      dn: 'CN=John M. Doe,OU=Employees,DC=lab,DC=local',
      cn: 'John M. Doe',
      middle_name: 'Marcus',
      telegram: '@jdoe_new',
      posix: { ...sampleUser.posix, gecos: '' },
    };
    vi.spyOn(api, 'getUser').mockResolvedValue(sampleUser);
    const updateSpy = vi.spyOn(api, 'updateUser').mockResolvedValue(renamedUser);

    renderWithRoute('/users/u-jdoe', me);

    expect(await screen.findByText('John Doe')).toBeInTheDocument();
    const cnInput = inputNextToLabel('Full Name (CN)');
    const mnInput = inputNextToLabel('Middle Name');
    const tgInput = inputNextToLabel('Telegram');
    const gecosInput = inputNextToLabel('GECOS');
    expect(gecosInput.value).toBe('John M. Doe');

    await user.clear(cnInput);
    await user.type(cnInput, 'John M. Doe');
    await user.clear(mnInput);
    await user.type(mnInput, 'Marcus');
    await user.clear(tgInput);
    await user.type(tgInput, '@jdoe_new');
    await user.clear(gecosInput);
    await user.click(screen.getAllByRole('button', { name: 'Save changes' })[0]);

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith(
        'u-jdoe',
        expect.objectContaining({
          cn: 'John M. Doe',
          middle_name: 'Marcus',
          mobile: '+1-555-0100',
          company: 'Acme Corp',
          l: 'Berlin',
          telegram: '@jdoe_new',
          posix: expect.objectContaining({ clear_gecos: true }),
        }),
      );
    });
  });
});
