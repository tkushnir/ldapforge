import { describe, it, expect } from 'vitest';
import {
  isUserFieldAvailable,
  parseFilterParam,
  parsePresenceParam,
  serializeFilterRule,
} from './userFilters';
import { Capabilities, EffectivePolicy } from '../api/client';

const basePolicy: EffectivePolicy = {
  matched_roles: ['helpdesk'],
  ui_mode: 'tree',
  capabilities: { users: ['read'], groups: ['read'], ous: ['read'], rbac: [] },
  allowed_ous: ['*'],
  default_user_ou: '',
  default_group_ou: '',
  allowed_groups: ['*'],
  denied_groups: [],
  visible_fields: ['username', 'displayName', 'department', 'otherMailbox', 'telephoneNumber'],
  editable_fields: [],
  required_fields: [],
};

const baseCaps: Capabilities = {
  driver_name: 'samba-ad',
  supports_uac: true,
  supports_lockout: true,
  supports_account_expires: true,
  supports_must_change_password: true,
  supports_posix: true,
  posix_enabled: false,
  posix_auto_allocate: false,
  group_kinds: ['ad_group'],
  supports_ou_tree: true,
  supports_archive_ou: false,
  supports_avatar: true,
  supports_other_mailbox: true,
  supports_telegram: false,
};

describe('userFilters helpers', () => {
  it('parses presence and generic filter parameters with aliases', () => {
    expect(parsePresenceParam('with')).toBe('with');
    expect(parsePresenceParam('present')).toBe('with');
    expect(parsePresenceParam('without')).toBe('without');
    expect(parsePresenceParam('empty')).toBe('without');
    expect(parsePresenceParam('invalid')).toBe('');

    expect(parseFilterParam('department:contains:IT')).toEqual({
      field: 'department',
      op: 'contains',
      value: 'IT',
    });
    expect(parseFilterParam('other_mailbox:without')).toEqual({
      field: 'otherMailbox',
      op: 'empty',
    });
    expect(parseFilterParam('office:contains:Room: 402')).toEqual({
      field: 'physicalDeliveryOfficeName',
      op: 'contains',
      value: 'Room: 402',
    });
    expect(parseFilterParam('avatar:contains:png')).toBeNull();
    expect(parseFilterParam('unknown:present')).toBeNull();
    expect(parseFilterParam('title:contains:')).toBeNull();

    expect(serializeFilterRule({ field: 'mobile', op: 'empty' })).toBe('mobile:empty');
    expect(serializeFilterRule({ field: 'title', op: 'equals', value: 'Lead' })).toBe('title:equals:Lead');
    expect(serializeFilterRule({ field: 'title', op: 'contains', value: '   ' })).toBeNull();
  });

  it('respects both RBAC visible_fields and driver capabilities', () => {
    expect(isUserFieldAvailable('department', basePolicy, baseCaps)).toBe(true);
    expect(isUserFieldAvailable('otherMailbox', basePolicy, baseCaps)).toBe(true);
    expect(isUserFieldAvailable('telephoneNumber', basePolicy, baseCaps)).toBe(true);
    // Not in visible_fields
    expect(isUserFieldAvailable('mobile', basePolicy, baseCaps)).toBe(false);
    expect(isUserFieldAvailable('avatar', basePolicy, baseCaps)).toBe(false);
    // Unsupported by driver even with wildcard visible_fields
    expect(isUserFieldAvailable('telegram', { ...basePolicy, visible_fields: ['*'] }, baseCaps)).toBe(false);
    expect(isUserFieldAvailable('otherMailbox', { ...basePolicy, visible_fields: ['*'] }, { ...baseCaps, supports_other_mailbox: false })).toBe(false);
  });
});
