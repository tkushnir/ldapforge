import { POSIXUser, UIUserCreateConfig } from '../api/client';

const PLACEHOLDER_RE = /\{\{([^{}]+)\}\}/g;

export interface CreateFormModeResolution {
  simplifiedAvailable: boolean;
  defaultSimplified: boolean;
  canSwitchMode: boolean;
}

export interface AutofillEvaluation {
  suggestedUsername: string;
  resolved: Record<string, string>;
}

export function hasPOSIXAccount(posix?: POSIXUser | null): boolean {
  if (!posix) return false;
  return (
    posix.uid_number != null ||
    posix.gid_number != null ||
    Boolean(posix.home_directory?.trim()) ||
    Boolean(posix.login_shell?.trim())
  );
}

export function isASCIIOnly(val: string): boolean {
  for (let i = 0; i < val.length; i++) {
    const code = val.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) {
      return false;
    }
  }
  return true;
}

export function resolveCreateFormMode(
  cfg: UIUserCreateConfig | undefined,
  uiMode: 'tree' | 'operator',
): CreateFormModeResolution {
  if (!cfg || cfg.mode === 'standard') {
    return { simplifiedAvailable: false, defaultSimplified: false, canSwitchMode: false };
  }
  if (uiMode === 'operator') {
    return { simplifiedAvailable: true, defaultSimplified: true, canSwitchMode: false };
  }
  const defaultSimplified = cfg.mode === 'simplified';
  return {
    simplifiedAvailable: true,
    defaultSimplified,
    canSwitchMode: Boolean(cfg.allow_mode_switch),
  };
}

function applyTemplateFilter(value: string, filter: string): string {
  switch (filter.toLowerCase()) {
    case 'lower':
      return value.toLowerCase();
    case 'upper':
      return value.toUpperCase();
    case 'trim':
      return value.trim();
    case 'initial': {
      const chars = Array.from(value.trim());
      return chars[0] ?? '';
    }
    case 'slug':
      return value
        .trim()
        .toLowerCase()
        .replace(/\s+/g, '.')
        .replace(/[^a-z0-9._-]/g, '')
        .replace(/\.{2,}/g, '.')
        .replace(/^[._-]+|[._-]+$/g, '');
    default:
      return value;
  }
}

function lookupVar(vars: Record<string, string>, name: string): string {
  if (Object.prototype.hasOwnProperty.call(vars, name)) {
    return vars[name] ?? '';
  }
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(vars)) {
    if (k.toLowerCase() === lower) {
      return v ?? '';
    }
  }
  return '';
}

function renderTemplateInternal(
  template: string,
  vars: Record<string, string>,
): { value: string; placeholderCount: number; emptyPlaceholderCount: number } {
  let placeholderCount = 0;
  let emptyPlaceholderCount = 0;

  const replaced = template.replace(PLACEHOLDER_RE, (_, rawExpr: string) => {
    placeholderCount++;
    const parts = rawExpr.split('|');
    const varName = parts[0].trim().replace(/^\./, '');
    let val = lookupVar(vars, varName).trim();
    for (let i = 1; i < parts.length; i++) {
      const flt = parts[i].trim();
      if (flt) {
        val = applyTemplateFilter(val, flt);
      }
    }
    if (!val) {
      emptyPlaceholderCount++;
    }
    return val;
  });

  if (placeholderCount > 0 && emptyPlaceholderCount === placeholderCount) {
    return { value: '', placeholderCount, emptyPlaceholderCount };
  }

  return {
    value: replaced.replace(/\s+/g, ' ').trim(),
    placeholderCount,
    emptyPlaceholderCount,
  };
}

export function renderAutofillTemplate(template: string, vars: Record<string, string>): string {
  return renderTemplateInternal(template, vars).value;
}

export function evaluateUserCreateAutofill(
  autofill: Record<string, string> | undefined,
  formValues: Record<string, string>,
  options?: { usernameManuallyEdited?: boolean },
): AutofillEvaluation {
  if (!autofill || Object.keys(autofill).length === 0) {
    return { suggestedUsername: '', resolved: {} };
  }

  const vars: Record<string, string> = {};
  for (const [k, v] of Object.entries(formValues)) {
    vars[k] = v.trim();
  }

  let suggestedUsername = '';
  const resolved: Record<string, string> = {};

  if (autofill.username) {
    const res = renderTemplateInternal(autofill.username, vars);
    suggestedUsername = res.emptyPlaceholderCount > 0 ? res.value.replace(/^[._-]+|[._-]+$/g, '') : res.value;
    const effectiveUsername =
      options?.usernameManuallyEdited && vars.username
        ? vars.username
        : options?.usernameManuallyEdited
          ? ''
          : suggestedUsername || vars.username || '';
    vars.username = effectiveUsername;
    vars.sAMAccountName = effectiveUsername;
    vars.uid = effectiveUsername;
    if (effectiveUsername) {
      resolved.username = effectiveUsername;
    }
  } else if (vars.username) {
    vars.sAMAccountName = vars.username;
    vars.uid = vars.username;
  }

  const otherEntries = Object.entries(autofill).filter(([k]) => k !== 'username');

  // Two passes allow chained autofill templates (e.g. username -> displayName -> cn).
  for (let pass = 0; pass < 2; pass++) {
    for (const [target, tmpl] of otherEntries) {
      const val = renderAutofillTemplate(tmpl, vars);
      if (val) {
        resolved[target] = val;
        vars[target] = val;
      } else {
        delete resolved[target];
      }
    }
  }

  return { suggestedUsername, resolved };
}
