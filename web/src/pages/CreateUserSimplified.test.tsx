import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, act } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { api, MeResponse, UIUserCreateConfig, User } from '../api/client';
import { AuthProvider } from '../auth/AuthContext';
import i18n from '../i18n';
import { CreateUserPage } from './CreateUserPage';
import { UsersPage } from './UsersPage';

const simplifiedConfig: UIUserCreateConfig = {
  mode: 'simplified',
  allow_mode_switch: true,
  layout: 'single_column',
  sections: {
    avatar: true,
    target_ou: false,
    groups: true,
    account_flags: false,
    posix: 'toggle',
    preview: true,
  },
  defaults: {
    enabled: true,
    must_change_password: true,
    password_never_expires: false,
    enable_posix: false,
    login_shell: '/bin/zsh',
  },
  fields: [
    { key: 'givenName', label: { en: 'First Name (RU)', ru: 'Имя (по-русски)' }, required: true },
    { key: 'middleName', label: { en: 'Middle Name (RU)', ru: 'Отчество (по-русски)' } },
    { key: 'sn', label: { en: 'Last Name (RU)', ru: 'Фамилия (по-русски)' }, required: true },
    { key: 'first_name_en', label: { en: 'First Name (EN)', ru: 'Имя (по-английски)' }, required: true, ascii_only: true },
    { key: 'last_name_en', label: { en: 'Last Name (EN)', ru: 'Фамилия (по-английски)' }, required: true, ascii_only: true },
    { key: 'username', label: { en: 'Username', ru: 'Имя пользователя' }, required: true, ascii_only: true },
    { key: 'department', label: { en: 'Department', ru: 'Название подразделения' }, required: true },
    { key: 'physicalDeliveryOfficeName', label: { en: 'Room Number', ru: 'Номер комнаты' } },
    { key: 'telephoneNumber', label: { en: 'Work Phone', ru: 'Рабочий телефон' } },
    { key: 'mobile', label: { en: 'Mobile Phone', ru: 'Мобильный телефон' }, required: true },
    { key: 'otherMailbox', label: { en: 'Secondary E-mail', ru: 'Дополнительный E-mail' } },
  ],
  autofill: {
    username: '{{first_name_en | initial | lower}}.{{last_name_en | lower}}',
    cn: '{{username}}',
    displayName: '{{sn}} {{givenName}} {{middleName}}',
    mail: '{{username}}@corp.local',
    gecos: '{{first_name_en}} {{last_name_en}}',
  },
};

function makeMe(opts?: { uiMode?: 'tree' | 'operator'; userCreate?: UIUserCreateConfig; defaultShell?: string }): MeResponse {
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
      matched_roles: [opts?.uiMode === 'operator' ? 'hr-operator' : 'admin'],
      ui_mode: opts?.uiMode ?? 'tree',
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
      supports_posix: true,
      posix_enabled: true,
      posix_auto_allocate: true,
      group_kinds: ['ad_group'],
      supports_ou_tree: true,
      supports_archive_ou: false,
      supports_avatar: true,
      supports_telegram: false,
      supports_middle_name: true,
      supports_other_mailbox: true,
      supports_room_number: false,
    },
    ui: {
      fields: {},
      user_create: opts?.userCreate ?? simplifiedConfig,
    },
    directory: {
      base_dn: 'DC=lab,DC=local',
      user_base_dn: 'OU=Employees,DC=lab,DC=local',
      group_base_dn: 'OU=Groups,DC=lab,DC=local',
      default_cn: 'username',
      archive_ou: '',
      password_min_length: 12,
      posix: {
        mode: 'rfc2307',
        auto_allocate: true,
        user_private_group: false,
        uid_min: 10000,
        uid_max: 19999,
        gid_min: 20000,
        gid_max: 29999,
        default_gid: 10000,
        default_shell: opts?.defaultShell ?? '/bin/sh',
        home_dir_template: '/home/{{.Username}}',
      },
    },
  };
}

const createdUser: User = {
  dn: 'CN=i.ivanov,OU=Employees,DC=lab,DC=local',
  id: 'u-ivanov',
  username: 'i.ivanov',
  cn: 'i.ivanov',
  display_name: 'Иванов Иван Петрович',
  given_name: 'Иван',
  middle_name: 'Петрович',
  sn: 'Иванов',
  mail: 'i.ivanov@corp.local',
  other_mailbox: 'ivan.alt@example.com',
  telephone_number: '1042',
  mobile: '+7-900-000-0001',
  title: '',
  department: 'R&D',
  physical_delivery_office_name: '402',
  company: '',
  description: '',
  ou: 'OU=Employees,DC=lab,DC=local',
  enabled: true,
  locked: false,
  password_never_expires: false,
  must_change_password: true,
  protected: false,
  posix: { gecos: 'Ivan Ivanov' },
};

function renderPage(initialPath: string, me: MeResponse) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(['me'], me);
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[initialPath]}>
        <Routes>
          <Route
            path="/users"
            element={
              <AuthProvider>
                <UsersPage />
              </AuthProvider>
            }
          />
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

function inputForLabel(text: string): HTMLInputElement {
  const label = screen.getByText(text, { selector: 'label', exact: false });
  const input = label.parentElement?.querySelector('input');
  if (!input) throw new Error(`Input for label "${text}" not found`);
  return input as HTMLInputElement;
}

describe('Simplified CreateUserPage form, autofill, POSIX toggle, and RU localization', () => {
  beforeEach(async () => {
    vi.restoreAllMocks();
    await act(async () => {
      await i18n.changeLanguage('en');
    });
    vi.spyOn(api, 'ouTree').mockResolvedValue({
      tree: [{ dn: 'OU=Employees,DC=lab,DC=local', id: 'ou-emp', name: 'Employees', parent_dn: 'DC=lab,DC=local', is_container: false, protected: false }],
    });
    vi.spyOn(api, 'listGroups').mockResolvedValue({
      items: [{ dn: 'CN=Developers,OU=Groups,DC=lab,DC=local', id: 'g-dev', name: 'Developers', kind: 'ad_group', description: '', ou: 'OU=Groups,DC=lab,DC=local', protected: false, member_count: 1 }],
      total: 1,
      page: 1,
      page_size: 200,
      total_pages: 1,
    });
  });

  it('auto-fills username/cn/displayName/mail/gecos and submits gecos-only when POSIX toggle is unchecked', async () => {
    const user = userEvent.setup();
    const me = makeMe({ uiMode: 'operator' });
    vi.spyOn(api, 'me').mockResolvedValue(me);
    const createSpy = vi.spyOn(api, 'createUser').mockResolvedValue(createdUser);

    renderPage('/users/new', me);

    // Operator does not see Simplified / Full form toggle.
    expect(screen.queryByRole('button', { name: 'Full form' })).not.toBeInTheDocument();
    // Target OU & Account Flags are hidden by default in simplified mode.
    expect(screen.queryByText('Target OU')).not.toBeInTheDocument();
    expect(screen.queryByText('Account enabled')).not.toBeInTheDocument();
    // Groups section is visible.
    expect(await screen.findByText('Developers')).toBeInTheDocument();

    // Fill Russian & English name fields + contact/room fields.
    await user.type(inputForLabel('First Name (RU)'), 'Иван');
    await user.type(inputForLabel('Middle Name (RU)'), 'Петрович');
    await user.type(inputForLabel('Last Name (RU)'), 'Иванов');
    await user.type(inputForLabel('First Name (EN)'), 'Ivan');
    await user.type(inputForLabel('Last Name (EN)'), 'Ivanov');

    // Username auto-suggests and live preview reflects all computed attributes.
    expect(inputForLabel('Username').value).toBe('i.ivanov');
    expect(screen.getAllByText('i.ivanov').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('Иванов Иван Петрович')).toBeInTheDocument();
    expect(screen.getByText('i.ivanov@corp.local')).toBeInTheDocument();
    expect(screen.getByText('Ivan Ivanov')).toBeInTheDocument();

    await user.type(inputForLabel('Department'), 'R&D');
    await user.type(inputForLabel('Room Number'), '402');
    await user.type(inputForLabel('Work Phone'), '1042');
    await user.type(inputForLabel('Mobile Phone'), '+7-900-000-0001');
    await user.type(inputForLabel('Secondary E-mail'), 'ivan.alt@example.com');
    await user.click(screen.getByLabelText('Developers'));

    const pwInput = screen.getByPlaceholderText('Initial password (set over TLS)');
    await user.type(pwInput, 'Str0ngPass123!');

    // POSIX toggle is unchecked by default -> UID/GID/home/shell inputs are hidden.
    const posixCheckbox = screen.getByLabelText('Add POSIX / RFC2307 attributes') as HTMLInputElement;
    expect(posixCheckbox.checked).toBe(false);
    expect(screen.queryByText('UID Number')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Create' }));

    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          username: 'i.ivanov',
          cn: 'i.ivanov',
          display_name: 'Иванов Иван Петрович',
          given_name: 'Иван',
          middle_name: 'Петрович',
          sn: 'Иванов',
          mail: 'i.ivanov@corp.local',
          department: 'R&D',
          physical_delivery_office_name: '402',
          telephone_number: '1042',
          mobile: '+7-900-000-0001',
          other_mailbox: 'ivan.alt@example.com',
          groups: ['CN=Developers,OU=Groups,DC=lab,DC=local'],
          auto_allocate_posix: false,
          posix: { gecos: 'Ivan Ivanov' },
        }),
      );
    });
    expect(await screen.findByText('Created User Detail')).toBeInTheDocument();
  });

  it('expands POSIX block with configured default login_shell when checked and allows admin mode switch', async () => {
    const user = userEvent.setup();
    const me = makeMe({ uiMode: 'tree' });
    vi.spyOn(api, 'me').mockResolvedValue(me);
    const createSpy = vi.spyOn(api, 'createUser').mockResolvedValue(createdUser);

    renderPage('/users/new', me);

    // Admin sees mode switcher and can switch to Full form and back.
    await user.click(screen.getByRole('button', { name: 'Full form' }));
    expect(screen.getByText('Target OU')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Simplified form' }));

    await user.type(inputForLabel('First Name (RU)'), 'Анна');
    await user.type(inputForLabel('Last Name (RU)'), 'Смирнова');
    await user.type(inputForLabel('First Name (EN)'), 'Anna');
    await user.type(inputForLabel('Last Name (EN)'), 'Smirnova');
    await user.type(inputForLabel('Department'), 'QA');
    await user.type(inputForLabel('Mobile Phone'), '+7-900-000-0002');
    await user.type(screen.getByPlaceholderText('Initial password (set over TLS)'), 'Str0ngPass123!');

    // Enable POSIX toggle -> expands POSIX inputs with YAML-configured default login_shell (/bin/zsh).
    await user.click(screen.getByLabelText('Add POSIX / RFC2307 attributes'));
    const shellInput = inputForLabel('Login Shell');
    expect(shellInput.value).toBe('/bin/zsh');

    await user.click(screen.getByRole('button', { name: 'Create' }));

    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          username: 'a.smirnova',
          auto_allocate_posix: true,
          posix: expect.objectContaining({
            login_shell: '/bin/zsh',
            gecos: 'Anna Smirnova',
          }),
        }),
      );
    });
  });

  it('uses "Создать пользователя" on UsersPage button in Russian locale and hides POSIX badge for gecos-only users', async () => {
    await act(async () => {
      await i18n.changeLanguage('ru');
    });
    const me = makeMe({ uiMode: 'tree' });
    vi.spyOn(api, 'me').mockResolvedValue(me);
    vi.spyOn(api, 'listUsers').mockResolvedValue({
      items: [createdUser],
      total: 1,
      page: 1,
      page_size: 25,
      total_pages: 1,
    });

    renderPage('/users', me);

    expect(await screen.findByRole('link', { name: /Создать пользователя/i })).toHaveAttribute('href', '/users/new');
    // User has only standalone gecos (no UID/GID), so no "— / —" POSIX badge is rendered.
    expect(screen.queryByText('— / —')).not.toBeInTheDocument();
  });
});
