/**
 * Resolves a configurable field label from a locale map returned by /api/v1/me.
 *
 * Fallback chain:
 *   1. Exact normalized language tag (e.g. "ru-ru")
 *   2. Base language code (e.g. "ru")
 *   3. "default" (set when YAML configured a plain string or explicit default key)
 *   4. "en"
 *   5. First deterministic configured key (when only a single non-English locale was set)
 *   6. Built-in i18n fallback
 */
export function resolveLocalizedLabel(
  labels: Record<string, string> | undefined,
  language: string,
  fallback: string,
): string {
  if (!labels) return fallback;
  const normalized = new Map<string, string>();
  for (const [k, v] of Object.entries(labels)) {
    const key = k.trim().toLowerCase().replace(/_/g, '-');
    const val = typeof v === 'string' ? v.trim() : '';
    if (key && val) {
      normalized.set(key, val);
    }
  }
  if (normalized.size === 0) return fallback;

  const lang = (language || '').trim().toLowerCase().replace(/_/g, '-');
  if (lang && normalized.has(lang)) {
    return normalized.get(lang)!;
  }
  const baseLang = lang.split('-')[0];
  if (baseLang && normalized.has(baseLang)) {
    return normalized.get(baseLang)!;
  }
  if (normalized.has('default')) {
    return normalized.get('default')!;
  }
  if (normalized.has('en')) {
    return normalized.get('en')!;
  }
  const firstKey = Array.from(normalized.keys()).sort()[0];
  return firstKey ? normalized.get(firstKey)! : fallback;
}

const LOCAL_PART_RE = /^[A-Za-z0-9.!#$%&'*+\-/=?^_`{|}~]+$/;
const DOMAIN_LABEL_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const ALPHA_TLD_RE = /^[A-Za-z]{2,}$/;
const PUNYCODE_TLD_RE = /^xn--[A-Za-z0-9-]{2,}$/i;

/**
 * Strict email validation matching the Go backend's directory.ValidateEmail.
 * Empty values return true (optional field); enforce requiredness separately.
 */
export function isValidEmail(raw: string): boolean {
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code < 0x20 || code >= 0x7f) return false;
  }
  const val = raw.trim();
  if (!val) return true;
  if (val.length > 254 || val.includes(' ')) return false;
  const atIdx = val.indexOf('@');
  if (atIdx <= 0 || atIdx !== val.lastIndexOf('@')) return false;

  const local = val.slice(0, atIdx);
  const domain = val.slice(atIdx + 1);
  if (local.length > 64 || domain.length < 3 || domain.length > 253) return false;
  if (local.startsWith('.') || local.endsWith('.') || local.includes('..')) return false;
  if (!LOCAL_PART_RE.test(local)) return false;

  const labels = domain.split('.');
  if (labels.length < 2) return false;
  for (const label of labels) {
    if (!DOMAIN_LABEL_RE.test(label)) return false;
  }
  const tld = labels[labels.length - 1];
  return ALPHA_TLD_RE.test(tld) || PUNYCODE_TLD_RE.test(tld);
}
