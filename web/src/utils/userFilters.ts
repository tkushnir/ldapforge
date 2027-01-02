import {
  Capabilities,
  EffectivePolicy,
  fieldAllowed,
  PresenceFilter,
  User,
  UserFilterOp,
  UserFilterRule,
} from '../api/client';

export interface UserFieldMeta {
  key: string;
  labelKey: string;
  rbacKeys: string[];
  /** Can be shown as an optional / auto-revealed column in the Users table. */
  tableColumn: boolean;
  /** Supports text operators (contains/equals) in addition to present/empty. */
  supportsTextOps: boolean;
  /** Optional capability gate. */
  isSupported?: (caps: Capabilities) => boolean;
  /** Extracts formatted value from a User object for table display. */
  getValue: (u: User) => string;
}

export const USER_FILTER_FIELDS: UserFieldMeta[] = [
  {
    key: 'department',
    labelKey: 'users.department',
    rbacKeys: ['department'],
    tableColumn: true,
    supportsTextOps: true,
    getValue: (u) => u.department || '',
  },
  {
    key: 'otherMailbox',
    labelKey: 'users.otherMailbox',
    rbacKeys: ['otherMailbox'],
    tableColumn: true,
    supportsTextOps: true,
    isSupported: (c) => Boolean(c.supports_other_mailbox),
    getValue: (u) => u.other_mailbox || '',
  },
  {
    key: 'telephoneNumber',
    labelKey: 'users.telephone',
    rbacKeys: ['telephoneNumber'],
    tableColumn: true,
    supportsTextOps: true,
    getValue: (u) => u.telephone_number || '',
  },
  {
    key: 'mobile',
    labelKey: 'users.mobile',
    rbacKeys: ['mobile'],
    tableColumn: true,
    supportsTextOps: true,
    getValue: (u) => u.mobile || '',
  },
  {
    key: 'mail',
    labelKey: 'users.mail',
    rbacKeys: ['mail'],
    tableColumn: false, // already a default column
    supportsTextOps: true,
    getValue: (u) => u.mail || '',
  },
  {
    key: 'avatar',
    labelKey: 'avatar.section',
    rbacKeys: ['avatar', 'thumbnailPhoto', 'jpegPhoto'],
    tableColumn: false, // already rendered next to username
    supportsTextOps: false,
    isSupported: (c) => Boolean(c.supports_avatar),
    getValue: (u) => (u.has_avatar ? '✓' : ''),
  },
  {
    key: 'telegram',
    labelKey: 'users.telegram',
    rbacKeys: ['telegram'],
    tableColumn: true,
    supportsTextOps: true,
    isSupported: (c) => Boolean(c.supports_telegram),
    getValue: (u) => u.telegram || '',
  },
  {
    key: 'title',
    labelKey: 'users.titleField',
    rbacKeys: ['title'],
    tableColumn: true,
    supportsTextOps: true,
    getValue: (u) => u.title || '',
  },
  {
    key: 'company',
    labelKey: 'users.company',
    rbacKeys: ['company'],
    tableColumn: true,
    supportsTextOps: true,
    getValue: (u) => u.company || '',
  },
  {
    key: 'l',
    labelKey: 'users.locality',
    rbacKeys: ['l', 'locality'],
    tableColumn: true,
    supportsTextOps: true,
    getValue: (u) => u.l || '',
  },
  {
    key: 'physicalDeliveryOfficeName',
    labelKey: 'users.office',
    rbacKeys: ['physicalDeliveryOfficeName', 'office'],
    tableColumn: true,
    supportsTextOps: true,
    getValue: (u) => u.physical_delivery_office_name || '',
  },
  {
    key: 'roomNumber',
    labelKey: 'users.roomNumber',
    rbacKeys: ['roomNumber'],
    tableColumn: true,
    supportsTextOps: true,
    isSupported: (c) => Boolean(c.supports_room_number),
    getValue: (u) => u.room_number || '',
  },
  {
    key: 'description',
    labelKey: 'users.description',
    rbacKeys: ['description'],
    tableColumn: true,
    supportsTextOps: true,
    getValue: (u) => u.description || '',
  },
  {
    key: 'cn',
    labelKey: 'users.cn',
    rbacKeys: ['cn', 'name'],
    tableColumn: true,
    supportsTextOps: true,
    getValue: (u) => u.cn || '',
  },
  {
    key: 'displayName',
    labelKey: 'users.displayName',
    rbacKeys: ['displayName'],
    tableColumn: false, // already a default column
    supportsTextOps: true,
    getValue: (u) => u.display_name || '',
  },
  {
    key: 'givenName',
    labelKey: 'users.givenName',
    rbacKeys: ['givenName'],
    tableColumn: true,
    supportsTextOps: true,
    getValue: (u) => u.given_name || '',
  },
  {
    key: 'middleName',
    labelKey: 'users.middleName',
    rbacKeys: ['middleName'],
    tableColumn: true,
    supportsTextOps: true,
    isSupported: (c) => Boolean(c.supports_middle_name),
    getValue: (u) => u.middle_name || '',
  },
  {
    key: 'sn',
    labelKey: 'users.sn',
    rbacKeys: ['sn'],
    tableColumn: true,
    supportsTextOps: true,
    getValue: (u) => u.sn || '',
  },
  {
    key: 'gecos',
    labelKey: 'users.gecos',
    rbacKeys: ['gecos', 'posix', 'uidNumber'],
    tableColumn: true,
    supportsTextOps: true,
    isSupported: (c) => Boolean(c.posix_enabled || c.driver_name === 'samba-ad'),
    getValue: (u) => u.posix?.gecos || '',
  },
];

const FIELD_BY_KEY = new Map<string, UserFieldMeta>(USER_FILTER_FIELDS.map((f) => [f.key, f]));

const FIELD_ALIAS_MAP = new Map<string, string>([
  ['department', 'department'],
  ['departmentnumber', 'department'],
  ['othermailbox', 'otherMailbox'],
  ['other_mailbox', 'otherMailbox'],
  ['telephonenumber', 'telephoneNumber'],
  ['telephone_number', 'telephoneNumber'],
  ['phone', 'telephoneNumber'],
  ['mobile', 'mobile'],
  ['mail', 'mail'],
  ['email', 'mail'],
  ['avatar', 'avatar'],
  ['thumbnailphoto', 'avatar'],
  ['jpegphoto', 'avatar'],
  ['telegram', 'telegram'],
  ['title', 'title'],
  ['company', 'company'],
  ['o', 'company'],
  ['l', 'l'],
  ['locality', 'l'],
  ['city', 'l'],
  ['physicaldeliveryofficename', 'physicalDeliveryOfficeName'],
  ['office', 'physicalDeliveryOfficeName'],
  ['roomnumber', 'roomNumber'],
  ['room_number', 'roomNumber'],
  ['description', 'description'],
  ['cn', 'cn'],
  ['name', 'cn'],
  ['displayname', 'displayName'],
  ['display_name', 'displayName'],
  ['givenname', 'givenName'],
  ['given_name', 'givenName'],
  ['middlename', 'middleName'],
  ['middle_name', 'middleName'],
  ['sn', 'sn'],
  ['surname', 'sn'],
  ['gecos', 'gecos'],
]);

export function getUserFieldMeta(key: string): UserFieldMeta | undefined {
  const canonical = FIELD_ALIAS_MAP.get(key.trim().toLowerCase());
  return canonical ? FIELD_BY_KEY.get(canonical) : undefined;
}

export function isUserFieldAvailable(
  key: string,
  policy: EffectivePolicy | undefined,
  caps: Capabilities | undefined,
): boolean {
  const meta = getUserFieldMeta(key);
  if (!meta || !policy || !caps) return false;
  if (meta.isSupported && !meta.isSupported(caps)) return false;
  return meta.rbacKeys.some((rk) => fieldAllowed(policy.visible_fields, rk));
}

export function parsePresenceParam(raw: string | null): PresenceFilter {
  const v = (raw ?? '').trim().toLowerCase();
  if (v === 'with' || v === 'present' || v === 'set') return 'with';
  if (v === 'without' || v === 'empty' || v === 'unset') return 'without';
  return '';
}

export function parseFilterParam(expr: string): UserFilterRule | null {
  const trimmed = expr.trim();
  const firstColon = trimmed.indexOf(':');
  if (firstColon <= 0) return null;
  const fieldRaw = trimmed.slice(0, firstColon);
  const meta = getUserFieldMeta(fieldRaw);
  if (!meta) return null;

  const rest = trimmed.slice(firstColon + 1);
  const secondColon = rest.indexOf(':');
  const opRaw = (secondColon < 0 ? rest : rest.slice(0, secondColon)).trim().toLowerCase();
  const value = secondColon < 0 ? '' : rest.slice(secondColon + 1).trim();

  let op: UserFilterOp | null = null;
  if (opRaw === 'present' || opRaw === 'with' || opRaw === 'set') op = 'present';
  else if (opRaw === 'empty' || opRaw === 'without' || opRaw === 'unset') op = 'empty';
  else if (opRaw === 'contains' || opRaw === 'like') op = 'contains';
  else if (opRaw === 'equals' || opRaw === 'eq' || opRaw === 'exact') op = 'equals';
  if (!op) return null;

  if (!meta.supportsTextOps && (op === 'contains' || op === 'equals')) return null;
  if ((op === 'contains' || op === 'equals') && !value) return null;

  return {
    field: meta.key,
    op,
    ...(op === 'contains' || op === 'equals' ? { value } : {}),
  };
}

export function serializeFilterRule(rule: UserFilterRule): string | null {
  const meta = getUserFieldMeta(rule.field);
  if (!meta) return null;
  if (rule.op === 'present' || rule.op === 'empty') {
    return `${meta.key}:${rule.op}`;
  }
  const val = (rule.value ?? '').trim();
  if (!val || !meta.supportsTextOps) return null;
  return `${meta.key}:${rule.op}:${val}`;
}
