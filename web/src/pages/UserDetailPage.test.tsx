import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { api, MeResponse, User } from '../api/client';
import { AuthProvider } from '../auth/AuthContext';
import { UserDetailPage } from './UserDetailPage';

const adminMe: MeResponse = {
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
    capabilities: { users: ['read', 'update'], groups: ['read'], ous: ['read'], rbac: ['read'] },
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
    posix_enabled: false,
    posix_auto_allocate: false,
    group_kinds: ['security'],
    supports_ou_tree: true,
    supports_archive_ou: true,
    supports_avatar: true,
  },
  directory: {
    base_dn: 'DC=lab,DC=local',
    user_base_dn: 'OU=Employees,DC=lab,DC=local',
    group_base_dn: 'OU=Groups,DC=lab,DC=local',
    archive_ou: 'OU=Disabled,DC=lab,DC=local',
    password_min_length: 12,
    avatar: {
      max_size_px: 290,
      max_bytes: 102400,
    },
    posix: {
      mode: 'disabled',
      auto_allocate: false,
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

const userWithAvatar: User = {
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
  has_avatar: true,
  avatar_etag: 'etag-abc',
  groups: [],
};

function renderUserDetail() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(['me'], adminMe);
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={['/users/u-jdoe']}>
        <Routes>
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

describe('UserDetailPage avatar modal integration', () => {
  const origImage = globalThis.Image;
  const origFetch = globalThis.fetch;
  const origCreateObjectURL = URL.createObjectURL;
  const origRevokeObjectURL = URL.revokeObjectURL;

  beforeEach(() => {
    vi.restoreAllMocks();
    URL.createObjectURL = vi.fn(() => 'blob:mock-avatar');
    URL.revokeObjectURL = vi.fn();

    class MockImage {
      naturalWidth = 290;
      naturalHeight = 290;
      onload: (() => void) | null = null;
      onerror: (() => void) | null = null;
      set src(_val: string) {
        queueMicrotask(() => {
          this.onload?.();
        });
      }
    }
    vi.stubGlobal('Image', MockImage);

    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({
      clearRect: vi.fn(),
      fillRect: vi.fn(),
      save: vi.fn(),
      restore: vi.fn(),
      translate: vi.fn(),
      rotate: vi.fn(),
      scale: vi.fn(),
      drawImage: vi.fn(),
      fillStyle: '',
      imageSmoothingEnabled: true,
      imageSmoothingQuality: 'high',
    } as unknown as CanvasRenderingContext2D);

    vi.spyOn(HTMLCanvasElement.prototype, 'toBlob').mockImplementation((cb, type) => {
      cb(new Blob(['cropped-bytes'], { type: type || 'image/jpeg' }));
    });

    vi.spyOn(api, 'me').mockResolvedValue(adminMe);
    vi.spyOn(api, 'getUser').mockResolvedValue(userWithAvatar);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.stubGlobal('Image', origImage);
    vi.stubGlobal('fetch', origFetch);
    URL.createObjectURL = origCreateObjectURL;
    URL.revokeObjectURL = origRevokeObjectURL;
  });

  it('preloads current user avatar on Change photo click and allows clearing/removing it from the modal', async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      headers: new Headers({ 'Content-Type': 'image/jpeg' }),
      blob: async () => new Blob(['existing-jpg'], { type: 'image/jpeg' }),
    });
    vi.stubGlobal('fetch', fetchMock);
    const deleteSpy = vi.spyOn(api, 'deleteUserAvatar').mockResolvedValue({ has_avatar: false });

    renderUserDetail();

    const changeButtons = await screen.findAllByRole('button', { name: 'Change photo' });
    await user.click(changeButtons[changeButtons.length - 1]);

    // Existing avatar is fetched and loaded directly into the cropper.
    expect(await screen.findByRole('button', { name: 'Clear image' })).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/users/u-jdoe/avatar?v=etag-abc',
      expect.objectContaining({ credentials: 'same-origin' }),
    );

    // Clear inside the modal and confirm removal calls deleteUserAvatar and closes modal.
    await user.click(screen.getByRole('button', { name: 'Clear image' }));
    await user.click(screen.getByRole('button', { name: 'Remove avatar' }));

    await waitFor(() => {
      expect(deleteSpy).toHaveBeenCalledWith('u-jdoe');
    });
    expect(await screen.findByText('Avatar removed')).toBeInTheDocument();
  });
});
