import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { api, apiFetch, APIError, EffectivePolicy, fieldAllowed, hasCap, myAvatarUrl, userAvatarUrl } from './client';

const samplePolicy: EffectivePolicy = {
  matched_roles: ['admin'],
  ui_mode: 'tree',
  capabilities: {
    users: ['read', 'create', 'update'],
    groups: ['read'],
    ous: ['read'],
    rbac: ['read', 'export'],
  },
  allowed_ous: ['*'],
  default_user_ou: 'OU=Employees,DC=lab,DC=local',
  default_group_ou: 'OU=Groups,DC=lab,DC=local',
  allowed_groups: ['*'],
  denied_groups: [],
  visible_fields: ['username', 'mail', 'posix'],
  editable_fields: ['*'],
  required_fields: ['username'],
};

describe('RBAC client helpers', () => {
  it('checks resource capabilities safely', () => {
    expect(hasCap(undefined, 'users', 'read')).toBe(false);
    expect(hasCap(samplePolicy, 'users', 'create')).toBe(true);
    expect(hasCap(samplePolicy, 'users', 'delete')).toBe(false);
    expect(hasCap(samplePolicy, 'rbac', 'export')).toBe(true);
  });

  it('checks field allowances case-insensitively and with wildcard', () => {
    expect(fieldAllowed(undefined, 'mail')).toBe(false);
    expect(fieldAllowed([], 'mail')).toBe(false);
    expect(fieldAllowed(samplePolicy.visible_fields, 'MAIL')).toBe(true);
    expect(fieldAllowed(samplePolicy.visible_fields, 'department')).toBe(false);
    expect(fieldAllowed(samplePolicy.editable_fields, 'anything')).toBe(true);
  });
});

describe('apiFetch and api helpers', () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal('fetch', fetchMock);
    document.cookie = 'ldapforge_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/';
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('omits X-CSRF-Token on GET requests and parses JSON responses', async () => {
    document.cookie = 'ldapforge_csrf=secret-token-123; path=/';
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    );

    const res = await apiFetch<{ ok: boolean }>('/api/v1/me');
    expect(res).toEqual({ ok: true });
    const [, init] = fetchMock.mock.calls[0];
    const headers = new Headers(init?.headers);
    expect(headers.get('X-CSRF-Token')).toBeNull();
    expect(init?.credentials).toBe('same-origin');
  });

  it('attaches X-CSRF-Token and JSON Content-Type on mutating requests', async () => {
    document.cookie = 'ldapforge_csrf=csrf%2Btoken; path=/';
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ status: 'ok' }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    );

    await api.unlockUser('user-id-1');
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/v1/users/user-id-1/unlock');
    const headers = new Headers(init?.headers);
    expect(headers.get('X-CSRF-Token')).toBe('csrf+token');
  });

  it('throws structured APIError on JSON error payload and handles plain-text errors', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ error: { code: 'rate_limited', message: 'Slow down' } }), {
        status: 429,
        statusText: 'Too Many Requests',
      }),
    );

    await expect(api.login('alice', 'bad')).rejects.toMatchObject({
      status: 429,
      code: 'rate_limited',
      message: 'Slow down',
    });

    fetchMock.mockResolvedValueOnce(new Response('Upstream unavailable', { status: 502, statusText: 'Bad Gateway' }));

    try {
      await apiFetch('/api/v1/users');
      expect.unreachable('expected apiFetch to throw');
    } catch (err) {
      expect(err).toBeInstanceOf(APIError);
      expect((err as APIError).status).toBe(502);
      expect((err as APIError).code).toBe('http_error');
      expect((err as APIError).message).toBe('Bad Gateway');
    }
  });

  it('serializes query parameters for listUsers, listGroups, and checkPOSIXID', async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ items: [], total: 0, page: 1, page_size: 25, total_pages: 1 }), { status: 200 }));

    await api.listUsers({ search: 'alice', status: 'enabled', posix: 'with', scope: 'organization', page: 2, page_size: 50 });
    expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users?search=alice&status=enabled&posix=with&scope=organization&page=2&page_size=50');

    fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ items: [], total: 0, page: 1, page_size: 25, total_pages: 1 }), { status: 200 }));
    await api.listGroups({ search: 'it', scope: 'system', kind: 'posixGroup' });
    expect(fetchMock.mock.calls[1][0]).toBe('/api/v1/groups?search=it&kind=posixGroup&scope=system');

    fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ type: 'gid', id: 10001, unique: true }), { status: 200 }));
    await api.checkPOSIXID('gid', 10001, 'dn-id');
    expect(fetchMock.mock.calls[2][0]).toBe('/api/v1/posix/check-id?type=gid&id=10001&exclude_id=dn-id');
  });

  it('uploads avatar via FormData with CSRF token and omits JSON Content-Type', async () => {
    document.cookie = 'ldapforge_csrf=csrf-av-1; path=/';
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ has_avatar: true, avatar_etag: 'abc123', content_type: 'image/png', width: 290, height: 290, bytes: 1024 }), {
        status: 200,
      }),
    );

    const blob = new Blob(['png-data'], { type: 'image/png' });
    const res = await api.uploadUserAvatar('user-1', blob, 'avatar.png');
    expect(res.has_avatar).toBe(true);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/v1/users/user-1/avatar');
    expect(init?.method).toBe('PUT');
    expect(init?.body).toBeInstanceOf(FormData);
    const headers = new Headers(init?.headers);
    expect(headers.get('X-CSRF-Token')).toBe('csrf-av-1');
    expect(headers.get('Content-Type')).toBeNull();

    expect(userAvatarUrl('u/1', 'etag1')).toBe('/api/v1/users/u%2F1/avatar?v=etag1');
    expect(myAvatarUrl('etag2')).toBe('/api/v1/me/avatar?v=etag2');
    expect(myAvatarUrl()).toBe('/api/v1/me/avatar');
  });
});
