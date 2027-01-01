import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, act } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { api, MeResponse, User } from '../api/client';
import { AuthProvider } from '../auth/AuthContext';
import i18n from '../i18n';
import { CreateUserPage } from './CreateUserPage';
import { UserDetailPage } from './UserDetailPage';

function makeMe(opts: {
  supportsTelegram: boolean;
  supportsMiddleName?: boolean;
  supportsOtherMailbox?: boolean;
  otherMailboxLabel?: Record<string, string>;
  defaultCN?: 'display_name' | 'username';
  posixEnabled?: boolean;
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
      supports_other_mailbox: opts.supportsOtherMailbox ?? true,
    },
    ui: opts.otherMailboxLabel
      ? {
          fields: {
            other_mailbox: {
              label: opts.otherMailboxLabel,
            },
          },
        }
      : { fields: {} },
    directory: {
      base_dn: 'DC=lab,DC=local',
      user_base_dn: 'OU=Employees,DC=lab,DC=local',
      group_base_dn: 'OU=Groups,DC=lab,DC=local',
      default_cn: opts.defaultCN ?? 'display_name',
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
  other_mailbox: 'jdoe.personal@example.com',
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
    await user.type(inputNextToLabel('Other Mailbox'), 'jdoe.personal@example.com');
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
          other_mailbox: 'jdoe.personal@example.com',
          mobile: '+1-555-0100',
          company: 'Acme Corp',
          l: 'Berlin',
          telegram: '@jdoe',
          posix: expect.objectContaining({ gecos: 'John M. Doe' }),
        }),
      );
    });
  });

  it('hides telegram, middleName, and otherMailbox when directory schema does not define them', async () => {
    const user = userEvent.setup();
    const me = makeMe({ supportsTelegram: false, supportsMiddleName: false, supportsOtherMailbox: false, posixEnabled: false });
    vi.spyOn(api, 'me').mockResolvedValue(me);
    const userNoOptional = { ...sampleUser, middle_name: '', other_mailbox: '' };
    vi.spyOn(api, 'getUser').mockResolvedValue(userNoOptional);
    const updateSpy = vi.spyOn(api, 'updateUser').mockResolvedValue(userNoOptional);

    renderWithRoute('/users/u-jdoe', me);

    expect(await screen.findByText('John Doe')).toBeInTheDocument();
    expect(inputNextToLabel('Full Name (CN)').value).toBe('John Doe');
    expect(inputNextToLabel('Mobile Phone').value).toBe('+1-555-0100');
    expect(inputNextToLabel('Company').value).toBe('Acme Corp');
    expect(inputNextToLabel('City').value).toBe('Berlin');
    expect(screen.queryByText('Telegram', { selector: 'label' })).not.toBeInTheDocument();
    expect(screen.queryByText('Middle Name', { selector: 'label' })).not.toBeInTheDocument();
    expect(screen.queryByText('Other Mailbox', { selector: 'label' })).not.toBeInTheDocument();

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
    expect(updateSpy.mock.calls[0][1]).not.toHaveProperty('other_mailbox');
  });

  it('uses localized custom otherMailbox label and enforces strict email validation', async () => {
    const user = userEvent.setup();
    const me = makeMe({
      supportsTelegram: false,
      supportsMiddleName: true,
      supportsOtherMailbox: true,
      otherMailboxLabel: { en: 'Personal Email', ru: 'Личный e-mail' },
      posixEnabled: false,
    });
    vi.spyOn(api, 'me').mockResolvedValue(me);
    vi.spyOn(api, 'getUser').mockResolvedValue(sampleUser);
    const updateSpy = vi.spyOn(api, 'updateUser').mockResolvedValue({ ...sampleUser, other_mailbox: 'new.mail@example.org' });

    renderWithRoute('/users/u-jdoe', me);

    expect(await screen.findByText('John Doe')).toBeInTheDocument();
    expect(inputNextToLabel('Personal Email').value).toBe('jdoe.personal@example.com');

    // Switch language live to Russian and confirm custom localized label updates immediately.
    await act(async () => {
      await i18n.changeLanguage('ru');
    });
    const ruInput = inputNextToLabel('Личный e-mail');
    expect(ruInput.value).toBe('jdoe.personal@example.com');

    // Strict email validation blocks domain without TLD (e.g. user@localhost) before calling API.
    await user.clear(ruInput);
    await user.type(ruInput, 'jdoe@localhost');
    await user.click(screen.getAllByRole('button', { name: 'Сохранить' })[0]);

    expect(await screen.findByText('Поле «Личный e-mail» должно содержать корректный адрес e-mail')).toBeInTheDocument();
    expect(updateSpy).not.toHaveBeenCalled();

    // Valid email passes validation and submits cleanly.
    await user.clear(ruInput);
    await user.type(ruInput, 'new.mail@example.org');
    await user.click(screen.getAllByRole('button', { name: 'Сохранить' })[0]);

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith(
        'u-jdoe',
        expect.objectContaining({ other_mailbox: 'new.mail@example.org' }),
      );
    });
  });

  it('rejects invalid otherMailbox email on CreateUserPage with custom plain label', async () => {
    const user = userEvent.setup();
    const me = makeMe({
      supportsTelegram: false,
      supportsMiddleName: true,
      supportsOtherMailbox: true,
      otherMailboxLabel: { default: 'Backup Email' },
      posixEnabled: false,
    });
    vi.spyOn(api, 'me').mockResolvedValue(me);
    const createSpy = vi.spyOn(api, 'createUser').mockResolvedValue(sampleUser);

    renderWithRoute('/users/new', me);

    const requiredInputs = Array.from(document.querySelectorAll('input[required]')) as HTMLInputElement[];
    await user.type(requiredInputs[0], 'jdoe');
    await user.type(requiredInputs[1], 'StrongPass123!');
    await user.type(inputNextToLabel('Backup Email'), 'jdoe@localhost');
    await user.click(screen.getByRole('button', { name: 'Create' }));

    expect(await screen.findByText('Backup Email must be a valid email address')).toBeInTheDocument();
    expect(createSpy).not.toHaveBeenCalled();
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

  it('previews CN from username when directory.default_cn is username and omits cn unless overridden', async () => {
    await act(async () => {
      await i18n.changeLanguage('en');
    });
    const user = userEvent.setup();
    const me = makeMe({ supportsTelegram: false, defaultCN: 'username' });
    vi.spyOn(api, 'me').mockResolvedValue(me);
    const createSpy = vi.spyOn(api, 'createUser').mockResolvedValue({ ...sampleUser, cn: 'jdoe', dn: 'CN=jdoe,OU=Employees,DC=lab,DC=local' });
    vi.spyOn(api, 'getUser').mockResolvedValue({ ...sampleUser, cn: 'jdoe', dn: 'CN=jdoe,OU=Employees,DC=lab,DC=local' });

    renderWithRoute('/users/new', me);

    const cnInput = inputNextToLabel('Full Name (CN)');
    expect(cnInput.placeholder).toBe('Auto from username');

    const requiredInputs = Array.from(document.querySelectorAll('input[required]')) as HTMLInputElement[];
    await user.type(requiredInputs[0], 'jdoe');
    await user.type(requiredInputs[1], 'StrongPass123!');
    await user.type(inputNextToLabel('Display Name'), 'John Doe');

    expect(cnInput.placeholder).toBe('Auto: jdoe');
    await user.click(screen.getByRole('button', { name: 'Create' }));

    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          username: 'jdoe',
          display_name: 'John Doe',
        }),
      );
    });
    expect(createSpy.mock.calls[0][0]).not.toHaveProperty('cn');
  });

  it('previews CN from display name when directory.default_cn is display_name', async () => {
    await act(async () => {
      await i18n.changeLanguage('en');
    });
    const user = userEvent.setup();
    const me = makeMe({ supportsTelegram: false, defaultCN: 'display_name' });
    vi.spyOn(api, 'me').mockResolvedValue(me);

    renderWithRoute('/users/new', me);

    const cnInput = inputNextToLabel('Full Name (CN)');
    expect(cnInput.placeholder).toBe('Auto from display name or username');

    await user.type(inputNextToLabel('Display Name'), 'Alice Smith');
    expect(cnInput.placeholder).toBe('Auto: Alice Smith');
  });
});
