import { describe, it, expect } from 'vitest';
import {
  evaluateUserCreateAutofill,
  hasPOSIXAccount,
  isASCIIOnly,
  renderAutofillTemplate,
  resolveCreateFormMode,
} from './userCreate';
import { UIUserCreateConfig } from '../api/client';

describe('userCreate utilities', () => {
  it('renders autofill templates with filters, whitespace collapsing, and empty handling', () => {
    expect(
      renderAutofillTemplate('{{sn}} {{givenName}} {{middleName}}', {
        sn: 'Иванов',
        givenName: 'Иван',
        middleName: 'Петрович',
      }),
    ).toBe('Иванов Иван Петрович');

    // Empty optional middleName collapses extra spaces cleanly.
    expect(
      renderAutofillTemplate('{{sn}} {{givenName}} {{middleName}}', {
        sn: 'Иванов',
        givenName: 'Иван',
        middleName: '',
      }),
    ).toBe('Иванов Иван');

    // All-empty referenced placeholders yield empty string instead of stray suffix.
    expect(renderAutofillTemplate('{{username}}@corp.local', { username: '' })).toBe('');
    expect(renderAutofillTemplate('{{first_name_en | initial | lower}}.{{last_name_en | lower}}', {})).toBe('');

    // Static template without placeholders returns literal value.
    expect(renderAutofillTemplate('Acme Corp', {})).toBe('Acme Corp');

    // Filters: lower, upper, initial, trim, slug.
    expect(
      renderAutofillTemplate('{{first_name_en | initial | lower}}.{{last_name_en | slug}}', {
        first_name_en: '  Ivan ',
        last_name_en: '  Ivanov-Petrov! ',
      }),
    ).toBe('i.ivanov-petrov');
    expect(renderAutofillTemplate('{{code | trim | upper}}', { code: ' ab-1 ' })).toBe('AB-1');
  });

  it('chains username suggestion into cn, mail, displayName, and gecos and respects manual username edit', () => {
    const autofill = {
      username: '{{first_name_en | initial | lower}}.{{last_name_en | lower}}',
      cn: '{{username}}',
      displayName: '{{sn}} {{givenName}} {{middleName}}',
      mail: '{{username}}@corp.local',
      gecos: '{{first_name_en}} {{last_name_en}}',
    };

    const autoRes = evaluateUserCreateAutofill(autofill, {
      givenName: 'Иван',
      middleName: '',
      sn: 'Иванов',
      first_name_en: 'Ivan',
      last_name_en: 'Ivanov',
    });
    expect(autoRes.suggestedUsername).toBe('i.ivanov');
    expect(autoRes.resolved).toEqual({
      username: 'i.ivanov',
      cn: 'i.ivanov',
      displayName: 'Иванов Иван',
      mail: 'i.ivanov@corp.local',
      gecos: 'Ivan Ivanov',
    });

    // Partial English name strips dangling separator from suggestedUsername.
    const partialRes = evaluateUserCreateAutofill(autofill, {
      first_name_en: 'Ivan',
      last_name_en: '',
    });
    expect(partialRes.suggestedUsername).toBe('i');

    // Manual username override propagates into cn and mail.
    const manualRes = evaluateUserCreateAutofill(
      autofill,
      {
        givenName: 'Иван',
        middleName: 'Петрович',
        sn: 'Иванов',
        first_name_en: 'Ivan',
        last_name_en: 'Ivanov',
        username: 'ivanov.custom',
      },
      { usernameManuallyEdited: true },
    );
    expect(manualRes.resolved.username).toBe('ivanov.custom');
    expect(manualRes.resolved.cn).toBe('ivanov.custom');
    expect(manualRes.resolved.mail).toBe('ivanov.custom@corp.local');
    expect(manualRes.resolved.displayName).toBe('Иванов Иван Петрович');
    expect(manualRes.resolved.gecos).toBe('Ivan Ivanov');
  });

  it('validates ASCII strings and detects POSIX account identity vs standalone gecos', () => {
    expect(isASCIIOnly('Ivan Ivanov')).toBe(true);
    expect(isASCIIOnly('Иван Иванов')).toBe(false);
    expect(isASCIIOnly('bad\nchar')).toBe(false);

    expect(hasPOSIXAccount(null)).toBe(false);
    expect(hasPOSIXAccount({ gecos: 'Ivan Ivanov' })).toBe(false);
    expect(hasPOSIXAccount({ uid_number: 10001, gecos: 'Ivan Ivanov' })).toBe(true);
    expect(hasPOSIXAccount({ home_directory: '/home/jdoe' })).toBe(true);
  });

  it('resolves create form mode across standard, simplified, and operator_only configs', () => {
    const base: UIUserCreateConfig = {
      mode: 'simplified',
      allow_mode_switch: true,
      layout: 'single_column',
      sections: { avatar: true, target_ou: false, groups: true, account_flags: false, posix: 'toggle', preview: true },
      defaults: { enabled: true, must_change_password: true, password_never_expires: false, enable_posix: false },
      fields: [],
      autofill: {},
    };

    expect(resolveCreateFormMode(undefined, 'tree')).toEqual({
      simplifiedAvailable: false,
      defaultSimplified: false,
      canSwitchMode: false,
    });
    expect(resolveCreateFormMode(base, 'operator')).toEqual({
      simplifiedAvailable: true,
      defaultSimplified: true,
      canSwitchMode: false,
    });
    expect(resolveCreateFormMode(base, 'tree')).toEqual({
      simplifiedAvailable: true,
      defaultSimplified: true,
      canSwitchMode: true,
    });
    expect(resolveCreateFormMode({ ...base, mode: 'operator_only', allow_mode_switch: true }, 'tree')).toEqual({
      simplifiedAvailable: true,
      defaultSimplified: false,
      canSwitchMode: true,
    });
    expect(resolveCreateFormMode({ ...base, mode: 'operator_only', allow_mode_switch: false }, 'operator')).toEqual({
      simplifiedAvailable: true,
      defaultSimplified: true,
      canSwitchMode: false,
    });
  });
});
