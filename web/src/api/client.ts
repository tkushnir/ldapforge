export interface AuthConfig {
  ldap_enabled: boolean;
  oidc_enabled: boolean;
  oidc_display_name: string;
  driver: string;
  version: string;
}

export interface EffectivePolicy {
  matched_roles: string[];
  ui_mode: 'tree' | 'operator';
  capabilities: {
    users: string[];
    groups: string[];
    ous: string[];
    rbac: string[];
  };
  allowed_ous: string[];
  default_user_ou: string;
  default_group_ou: string;
  allowed_groups: string[];
  denied_groups: string[];
  visible_fields: string[];
  editable_fields: string[];
  required_fields: string[];
}

export interface Capabilities {
  driver_name: string;
  supports_uac: boolean;
  supports_lockout: boolean;
  supports_account_expires: boolean;
  supports_must_change_password: boolean;
  supports_posix: boolean;
  posix_enabled: boolean;
  posix_auto_allocate: boolean;
  group_kinds: string[];
  supports_ou_tree: boolean;
  supports_archive_ou: boolean;
  supports_avatar?: boolean;
  supports_telegram?: boolean;
  supports_middle_name?: boolean;
  supports_other_mailbox?: boolean;
  supports_room_number?: boolean;
  supports_ad_group_types?: boolean;
  supports_nested_groups?: boolean;
  supports_primary_group?: boolean;
  supports_group_mail?: boolean;
}

export type ADGroupCategory = 'security' | 'distribution';
export type ADGroupScope = 'global' | 'domain_local' | 'universal' | 'builtin_local';
export type MemberObjectType = 'user' | 'group' | 'computer' | 'other';

export interface UIFieldConfig {
  label?: Record<string, string>;
}

export interface UIUserCreateFieldConfig {
  key: string;
  label?: Record<string, string>;
  placeholder?: Record<string, string>;
  required?: boolean;
  input_type?: 'text' | 'email' | 'tel';
  ascii_only?: boolean;
}

export interface UIUserCreateConfig {
  mode: 'standard' | 'simplified' | 'operator_only';
  allow_mode_switch: boolean;
  layout: 'single_column' | 'two_column';
  sections: {
    avatar: boolean;
    target_ou: boolean;
    groups: boolean;
    account_flags: boolean;
    posix: 'toggle' | 'always' | 'hidden';
    preview: boolean;
  };
  defaults: {
    enabled: boolean;
    must_change_password: boolean;
    password_never_expires: boolean;
    enable_posix: boolean;
    login_shell?: string;
  };
  fields: UIUserCreateFieldConfig[];
  autofill: Record<string, string>;
}

export interface UIConfig {
  fields?: {
    other_mailbox?: UIFieldConfig;
  };
  user_create?: UIUserCreateConfig;
}

export interface MeResponse {
  user: {
    id?: string;
    username: string;
    display_name: string;
    email: string;
    dn: string;
    auth_method: string;
    groups: string[];
    has_avatar?: boolean;
    avatar_etag?: string;
  };
  policy: EffectivePolicy;
  capabilities: Capabilities;
  ui?: UIConfig;
  directory: {
    base_dn: string;
    user_base_dn: string;
    group_base_dn: string;
    default_cn?: 'display_name' | 'username';
    archive_ou: string;
    password_min_length: number;
    avatar?: {
      max_size_px: number;
      max_bytes: number;
    };
    posix: {
      mode: string;
      auto_allocate: boolean;
      user_private_group: boolean;
      uid_min: number;
      uid_max: number;
      gid_min: number;
      gid_max: number;
      default_gid: number;
      default_shell: string;
      home_dir_template: string;
    };
  };
}

export interface POSIXUser {
  uid_number?: number | null;
  gid_number?: number | null;
  home_directory?: string;
  login_shell?: string;
  gecos?: string;
  clear_gecos?: boolean;
  nis_domain?: string;
}

export interface GroupRef {
  dn: string;
  id: string;
  name: string;
  kind?: string;
  group_category?: ADGroupCategory;
  group_scope?: ADGroupScope;
  is_primary?: boolean;
  can_manage_members?: boolean;
}

export interface MemberRef {
  dn: string;
  id: string;
  username: string;
  display_name: string;
  email?: string;
  object_type?: MemberObjectType;
  group_category?: ADGroupCategory;
  group_scope?: ADGroupScope;
  is_primary?: boolean;
  is_inherited?: boolean;
}

export interface User {
  dn: string;
  id: string;
  username: string;
  user_principal_name?: string;
  cn: string;
  display_name: string;
  given_name: string;
  middle_name?: string;
  sn: string;
  mail: string;
  other_mailbox?: string;
  telephone_number: string;
  mobile?: string;
  title: string;
  department: string;
  physical_delivery_office_name?: string;
  room_number?: string;
  company: string;
  l?: string;
  telegram?: string;
  description: string;
  ou: string;
  enabled: boolean;
  locked: boolean;
  password_never_expires: boolean;
  must_change_password: boolean;
  account_expires?: string | null;
  object_sid?: string;
  protected: boolean;
  system?: boolean;
  has_avatar?: boolean;
  avatar_etag?: string;
  primary_group_id?: number;
  primary_group?: GroupRef | null;
  groups?: GroupRef[];
  posix?: POSIXUser | null;
}

export interface AvatarUploadResponse {
  has_avatar: boolean;
  avatar_etag: string;
  content_type: string;
  width: number;
  height: number;
  bytes: number;
}

export interface Group {
  dn: string;
  id: string;
  name: string;
  sam_account_name?: string;
  kind: string;
  description: string;
  mail?: string;
  group_category?: ADGroupCategory;
  group_scope?: ADGroupScope;
  group_type_raw?: number;
  ou: string;
  gid_number?: number | null;
  nis_domain?: string;
  object_sid?: string;
  protected: boolean;
  system?: boolean;
  member_count: number;
  members?: MemberRef[];
  primary_member_count?: number;
  primary_members?: MemberRef[];
  primary_members_truncated?: boolean;
  member_of?: GroupRef[];
  can_manage_members?: boolean;
  can_update?: boolean;
  can_delete?: boolean;
  can_move?: boolean;
}

export type ObjectScope = 'organization' | 'all' | 'system';
export type PresenceFilter = '' | 'with' | 'without';
export type UserFilterOp = 'contains' | 'equals' | 'present' | 'empty';

export interface UserFilterRule {
  field: string;
  op: UserFilterOp;
  value?: string;
}

export interface OUNode {
  dn: string;
  id: string;
  name: string;
  parent_dn: string;
  description?: string;
  is_container: boolean;
  protected: boolean;
  children?: OUNode[];
}

export interface PageResult<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface GroupPageResult extends PageResult<Group> {
  has_assignable_system_groups?: boolean;
}

export interface RoleDefinition {
  name: string;
  display_name: string;
  description?: string;
  match_groups: string[];
  ui_mode: 'tree' | 'operator';
  capabilities: {
    users: string[];
    groups: string[];
    ous: string[];
    rbac: string[];
  };
  scope: {
    allowed_ous: string[];
    default_user_ou?: string;
    default_group_ou?: string;
    allowed_groups: string[];
    denied_groups?: string[];
  };
  fields: {
    users: {
      visible: string[];
      editable: string[];
      required?: string[];
    };
  };
}

export class APIError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function getCookie(name: string): string {
  const m = document.cookie.match(new RegExp('(?:^|; )' + name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '=([^;]*)'));
  return m ? decodeURIComponent(m[1]) : '';
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body && !(init.body instanceof FormData) && !(init.body instanceof Blob) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const method = (init.method ?? 'GET').toUpperCase();
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
    const csrf = getCookie('ldapforge_csrf');
    if (csrf) {
      headers.set('X-CSRF-Token', csrf);
    }
  }

  const resp = await fetch(path, {
    ...init,
    headers,
    credentials: 'same-origin',
  });

  const text = await resp.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }

  if (!resp.ok) {
    const errObj = (data as { error?: { code?: string; message?: string } })?.error;
    throw new APIError(
      resp.status,
      errObj?.code ?? 'http_error',
      errObj?.message ?? resp.statusText,
    );
  }
  return data as T;
}

export const api = {
  authConfig: () => apiFetch<AuthConfig>('/api/v1/auth/config'),
  login: (username: string, password: string) =>
    apiFetch<MeResponse>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  logout: () => apiFetch<{ status: string }>('/api/v1/auth/logout', { method: 'POST' }),
  me: () => apiFetch<MeResponse>('/api/v1/me'),

  listUsers: (params: {
    search?: string;
    ou?: string;
    status?: string;
    posix?: string;
    scope?: ObjectScope;
    department?: string;
    has_other_mailbox?: PresenceFilter;
    has_telephone?: PresenceFilter;
    has_mobile?: PresenceFilter;
    has_mail?: PresenceFilter;
    has_avatar?: PresenceFilter;
    has_telegram?: PresenceFilter;
    filters?: string[];
    page?: number;
    page_size?: number;
  }) => {
    const sp = new URLSearchParams();
    if (params.search) sp.set('search', params.search);
    if (params.ou) sp.set('ou', params.ou);
    if (params.status) sp.set('status', params.status);
    if (params.posix) sp.set('posix', params.posix);
    if (params.scope) sp.set('scope', params.scope);
    if (params.department) sp.set('department', params.department);
    if (params.has_other_mailbox) sp.set('has_other_mailbox', params.has_other_mailbox);
    if (params.has_telephone) sp.set('has_telephone', params.has_telephone);
    if (params.has_mobile) sp.set('has_mobile', params.has_mobile);
    if (params.has_mail) sp.set('has_mail', params.has_mail);
    if (params.has_avatar) sp.set('has_avatar', params.has_avatar);
    if (params.has_telegram) sp.set('has_telegram', params.has_telegram);
    if (params.filters) {
      for (const f of params.filters) {
        if (f) sp.append('filter', f);
      }
    }
    if (params.page) sp.set('page', String(params.page));
    if (params.page_size) sp.set('page_size', String(params.page_size));
    return apiFetch<PageResult<User>>(`/api/v1/users?${sp.toString()}`);
  },
  getUser: (id: string) => apiFetch<User>(`/api/v1/users/${encodeURIComponent(id)}`),
  createUser: (payload: Record<string, unknown>) =>
    apiFetch<User>('/api/v1/users', { method: 'POST', body: JSON.stringify(payload) }),
  updateUser: (id: string, payload: Record<string, unknown>) =>
    apiFetch<User>(`/api/v1/users/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  uploadUserAvatar: (id: string, blob: Blob, filename = 'avatar.jpg') => {
    const fd = new FormData();
    fd.append('file', blob, filename);
    return apiFetch<AvatarUploadResponse>(`/api/v1/users/${encodeURIComponent(id)}/avatar`, {
      method: 'PUT',
      body: fd,
    });
  },
  deleteUserAvatar: (id: string) =>
    apiFetch<{ has_avatar: boolean }>(`/api/v1/users/${encodeURIComponent(id)}/avatar`, { method: 'DELETE' }),
  resetPassword: (id: string, password: string, mustChange: boolean) =>
    apiFetch<{ status: string }>(`/api/v1/users/${encodeURIComponent(id)}/password`, {
      method: 'POST',
      body: JSON.stringify({ password, must_change_password: mustChange }),
    }),
  updateUAC: (id: string, payload: Record<string, unknown>) =>
    apiFetch<User>(`/api/v1/users/${encodeURIComponent(id)}/uac`, { method: 'PATCH', body: JSON.stringify(payload) }),
  unlockUser: (id: string) =>
    apiFetch<{ status: string }>(`/api/v1/users/${encodeURIComponent(id)}/unlock`, { method: 'POST' }),
  disableUser: (id: string, moveToArchive: boolean) =>
    apiFetch<{ status: string }>(`/api/v1/users/${encodeURIComponent(id)}/disable`, {
      method: 'POST',
      body: JSON.stringify({ move_to_archive: moveToArchive }),
    }),
  moveUser: (id: string, targetOU: string) =>
    apiFetch<{ dn: string; id: string }>(`/api/v1/users/${encodeURIComponent(id)}/move`, {
      method: 'POST',
      body: JSON.stringify({ target_ou: targetOU }),
    }),
  deleteUser: (id: string, confirmName: string) =>
    apiFetch<{ status: string }>(`/api/v1/users/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      body: JSON.stringify({ confirm_name: confirmName }),
    }),
  addUserGroup: (userId: string, groupDN: string) =>
    apiFetch<{ status: string }>(`/api/v1/users/${encodeURIComponent(userId)}/groups`, {
      method: 'POST',
      body: JSON.stringify({ group_dn: groupDN }),
    }),
  removeUserGroup: (userId: string, groupId: string) =>
    apiFetch<{ status: string }>(
      `/api/v1/users/${encodeURIComponent(userId)}/groups/${encodeURIComponent(groupId)}`,
      { method: 'DELETE' },
    ),
  setUserPrimaryGroup: (userId: string, groupDN: string) =>
    apiFetch<User>(`/api/v1/users/${encodeURIComponent(userId)}/primary-group`, {
      method: 'PUT',
      body: JSON.stringify({ group_dn: groupDN }),
    }),

  listGroups: (params: {
    search?: string;
    ou?: string;
    kind?: string;
    scope?: ObjectScope;
    category?: string;
    group_scope?: string;
    assignable?: boolean;
    page?: number;
    page_size?: number;
  }) => {
    const sp = new URLSearchParams();
    if (params.search) sp.set('search', params.search);
    if (params.ou) sp.set('ou', params.ou);
    if (params.kind) sp.set('kind', params.kind);
    if (params.scope) sp.set('scope', params.scope);
    if (params.category) sp.set('category', params.category);
    if (params.group_scope) sp.set('group_scope', params.group_scope);
    if (params.assignable) sp.set('assignable', 'true');
    if (params.page) sp.set('page', String(params.page));
    if (params.page_size) sp.set('page_size', String(params.page_size));
    return apiFetch<GroupPageResult>(`/api/v1/groups?${sp.toString()}`);
  },
  getGroup: (id: string) => apiFetch<Group>(`/api/v1/groups/${encodeURIComponent(id)}`),
  createGroup: (payload: Record<string, unknown>) =>
    apiFetch<Group>('/api/v1/groups', { method: 'POST', body: JSON.stringify(payload) }),
  updateGroup: (id: string, payload: Record<string, unknown>) =>
    apiFetch<Group>(`/api/v1/groups/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  moveGroup: (id: string, targetOU: string) =>
    apiFetch<{ dn: string; id: string }>(`/api/v1/groups/${encodeURIComponent(id)}/move`, {
      method: 'POST',
      body: JSON.stringify({ target_ou: targetOU }),
    }),
  deleteGroup: (id: string, confirmName: string) =>
    apiFetch<{ status: string }>(`/api/v1/groups/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      body: JSON.stringify({ confirm_name: confirmName }),
    }),
  addGroupMember: (groupId: string, memberDN: string) =>
    apiFetch<{ status: string }>(`/api/v1/groups/${encodeURIComponent(groupId)}/members`, {
      method: 'POST',
      body: JSON.stringify({ member_dn: memberDN }),
    }),
  removeGroupMember: (groupId: string, memberId: string) =>
    apiFetch<{ status: string }>(
      `/api/v1/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(memberId)}`,
      { method: 'DELETE' },
    ),
  listEffectiveGroupMembers: (groupId: string, params: { page?: number; page_size?: number } = {}) => {
    const sp = new URLSearchParams();
    if (params.page) sp.set('page', String(params.page));
    if (params.page_size) sp.set('page_size', String(params.page_size));
    const qs = sp.toString();
    return apiFetch<PageResult<MemberRef>>(
      `/api/v1/groups/${encodeURIComponent(groupId)}/effective-members${qs ? `?${qs}` : ''}`,
    );
  },

  ouTree: () => apiFetch<{ tree: OUNode[] }>('/api/v1/ous/tree'),
  createOU: (parentDN: string, name: string, description: string) =>
    apiFetch<OUNode>('/api/v1/ous', {
      method: 'POST',
      body: JSON.stringify({ parent_dn: parentDN, name, description }),
    }),
  renameOU: (id: string, name: string) =>
    apiFetch<{ dn: string; id: string }>(`/api/v1/ous/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify({ name }),
    }),
  deleteOU: (id: string) =>
    apiFetch<{ status: string }>(`/api/v1/ous/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  nextPOSIXID: (type: 'uid' | 'gid') =>
    apiFetch<{ type: string; id: number }>(`/api/v1/posix/next-id?type=${type}`),
  checkPOSIXID: (type: 'uid' | 'gid', id: number, excludeId?: string) => {
    const sp = new URLSearchParams({ type, id: String(id) });
    if (excludeId) sp.set('exclude_id', excludeId);
    return apiFetch<{ type: string; id: number; unique: boolean }>(`/api/v1/posix/check-id?${sp.toString()}`);
  },

  rbacMatrix: () =>
    apiFetch<{ roles: RoleDefinition[]; yaml: string; helm_values_yaml?: string; configmap_yaml: string }>('/api/v1/rbac/matrix'),
  rbacValidate: (payload: { yaml?: string; roles?: RoleDefinition[] }) =>
    apiFetch<{ valid: boolean; error?: string; roles?: RoleDefinition[]; yaml?: string; helm_values_yaml?: string; configmap_yaml?: string }>(
      '/api/v1/rbac/validate',
      { method: 'POST', body: JSON.stringify(payload) },
    ),
};

export function hasCap(policy: EffectivePolicy | undefined, res: 'users' | 'groups' | 'ous' | 'rbac', action: string): boolean {
  if (!policy) return false;
  return policy.capabilities[res]?.includes(action) ?? false;
}

export function fieldAllowed(list: string[] | undefined, name: string): boolean {
  if (!list || list.length === 0) return false;
  const lower = name.toLowerCase();
  return list.some((f) => f === '*' || f.toLowerCase() === lower);
}

export function userAvatarUrl(id: string, etag?: string): string {
  const base = `/api/v1/users/${encodeURIComponent(id)}/avatar`;
  return etag ? `${base}?v=${encodeURIComponent(etag)}` : base;
}

export function myAvatarUrl(etag?: string): string {
  return etag ? `/api/v1/me/avatar?v=${encodeURIComponent(etag)}` : '/api/v1/me/avatar';
}
