import { describe, it, expect } from 'vitest';
import { isValidEmail, resolveLocalizedLabel } from './fields';

describe('resolveLocalizedLabel', () => {
  it('falls back to built-in i18n label when config is absent or empty', () => {
    expect(resolveLocalizedLabel(undefined, 'en', 'Other Mailbox')).toBe('Other Mailbox');
    expect(resolveLocalizedLabel({}, 'ru', 'Дополнительный e-mail')).toBe('Дополнительный e-mail');
    expect(resolveLocalizedLabel({ en: '   ' }, 'en', 'Other Mailbox')).toBe('Other Mailbox');
  });

  it('uses default label for plain string configs across all languages', () => {
    const plain = { default: 'Personal Email' };
    expect(resolveLocalizedLabel(plain, 'en', 'Other Mailbox')).toBe('Personal Email');
    expect(resolveLocalizedLabel(plain, 'ru', 'Дополнительный e-mail')).toBe('Personal Email');
  });

  it('matches exact locale, base language, default, en, and first configured key', () => {
    const labels = {
      en: 'Personal Email',
      ru: 'Личный e-mail',
      'ru-by': 'Асабісты e-mail',
    };
    expect(resolveLocalizedLabel(labels, 'ru-BY', 'Other Mailbox')).toBe('Асабісты e-mail');
    expect(resolveLocalizedLabel(labels, 'ru-RU', 'Other Mailbox')).toBe('Личный e-mail');
    expect(resolveLocalizedLabel(labels, 'en-US', 'Other Mailbox')).toBe('Personal Email');
    expect(resolveLocalizedLabel(labels, 'de', 'Other Mailbox')).toBe('Personal Email');

    const withDefault = { default: 'Backup Mail', ru: 'Резервная почта' };
    expect(resolveLocalizedLabel(withDefault, 'ru', 'Other Mailbox')).toBe('Резервная почта');
    expect(resolveLocalizedLabel(withDefault, 'fr', 'Other Mailbox')).toBe('Backup Mail');

    const ruOnly = { ru: 'Резервная почта' };
    expect(resolveLocalizedLabel(ruOnly, 'en', 'Other Mailbox')).toBe('Резервная почта');
  });
});

describe('isValidEmail', () => {
  it('accepts empty and valid strict email addresses', () => {
    expect(isValidEmail('')).toBe(true);
    expect(isValidEmail('   ')).toBe(true);
    expect(isValidEmail('alice@example.com')).toBe(true);
    expect(isValidEmail('alice.smith+tag@sub.corp-domain.co.uk')).toBe(true);
    expect(isValidEmail('user_1@lab.local')).toBe(true);
    expect(isValidEmail('admin@xn--80ahd1agd.xn--p1ai')).toBe(true);
  });

  it('rejects malformed, display-name, no-TLD, and non-ASCII addresses', () => {
    expect(isValidEmail('not-an-email')).toBe(false);
    expect(isValidEmail('alice@localhost')).toBe(false);
    expect(isValidEmail('Alice <alice@example.com>')).toBe(false);
    expect(isValidEmail('alice@example.c')).toBe(false);
    expect(isValidEmail('alice@example.123')).toBe(false);
    expect(isValidEmail('.alice@example.com')).toBe(false);
    expect(isValidEmail('alice..bob@example.com')).toBe(false);
    expect(isValidEmail('alice@-example.com')).toBe(false);
    expect(isValidEmail('alice bob@example.com')).toBe(false);
    expect(isValidEmail('alice@example.com\n')).toBe(false);
    expect(isValidEmail('иван@example.com')).toBe(false);
  });
});
