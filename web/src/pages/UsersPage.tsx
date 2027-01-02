import { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Search, UserPlus, Shield, Lock, SlidersHorizontal, Columns3, Plus, X, RotateCcw } from 'lucide-react';
import {
  api,
  fieldAllowed,
  hasCap,
  ObjectScope,
  PresenceFilter,
  userAvatarUrl,
  UserFilterOp,
} from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { Pagination } from '../components/Pagination';
import { UserAvatar } from '../components/UserAvatar';
import { resolveLocalizedLabel } from '../utils/fields';
import { hasPOSIXAccount } from '../utils/userCreate';
import {
  getUserFieldMeta,
  isUserFieldAvailable,
  parseFilterParam,
  parsePresenceParam,
  serializeFilterRule,
  USER_FILTER_FIELDS,
} from '../utils/userFilters';

const PINNED_COLUMNS_STORAGE_KEY = 'ldapforge_users_columns';

function parseScope(raw: string | null): ObjectScope {
  if (raw === 'all' || raw === 'system' || raw === 'organization') {
    return raw;
  }
  return 'organization';
}

function loadPinnedColumns(): string[] {
  try {
    const raw = window.localStorage.getItem(PINNED_COLUMNS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === 'string') : [];
  } catch {
    return [];
  }
}

export function UsersPage() {
  const { t, i18n } = useTranslation();
  const { me } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [knownDepartments, setKnownDepartments] = useState<string[]>([]);
  const [columnsOpen, setColumnsOpen] = useState(false);
  const [pinnedColumns, setPinnedColumns] = useState<string[]>(loadPinnedColumns);
  const columnsMenuRef = useRef<HTMLDivElement | null>(null);

  const search = searchParams.get('search') ?? '';
  const scope = parseScope(searchParams.get('scope'));
  const status = searchParams.get('status') ?? '';
  const posix = searchParams.get('posix') ?? '';
  const department = searchParams.get('department') ?? '';
  const hasOtherMailbox = parsePresenceParam(searchParams.get('has_other_mailbox'));
  const hasTelephone = parsePresenceParam(searchParams.get('has_telephone'));
  const hasMobile = parsePresenceParam(searchParams.get('has_mobile'));
  const hasMail = parsePresenceParam(searchParams.get('has_mail'));
  const hasAvatar = parsePresenceParam(searchParams.get('has_avatar'));
  const hasTelegram = parsePresenceParam(searchParams.get('has_telegram'));

  const filterParamsKey = searchParams.getAll('filter').join('\0');
  const parsedRules = useMemo(() => {
    if (!filterParamsKey) return [];
    const out: { raw: string; field: string; op: UserFilterOp; value?: string }[] = [];
    for (const raw of filterParamsKey.split('\0')) {
      const rule = parseFilterParam(raw);
      if (rule) {
        out.push({ raw, ...rule });
      }
    }
    return out;
  }, [filterParamsKey]);

  const initialHasAdvanced = Boolean(
    department ||
      hasOtherMailbox ||
      hasTelephone ||
      hasMobile ||
      hasMail ||
      hasAvatar ||
      hasTelegram ||
      parsedRules.length > 0,
  );
  const [filtersOpen, setFiltersOpen] = useState(initialHasAdvanced);

  // Draft state for adding a custom attribute condition.
  const [draftField, setDraftField] = useState('title');
  const [draftOp, setDraftOp] = useState<UserFilterOp>('contains');
  const [draftValue, setDraftValue] = useState('');

  const updateParam = (key: string, value: string, defaultValue = '') => {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (!value || value === defaultValue) {
          next.delete(key);
        } else {
          next.set(key, value);
        }
        return next;
      },
      { replace: true },
    );
    setPage(1);
  };

  const addFilterRule = () => {
    const serialized = serializeFilterRule({
      field: draftField,
      op: draftOp,
      value: draftValue,
    });
    if (!serialized) return;
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        const existing = next.getAll('filter');
        if (!existing.includes(serialized)) {
          next.append('filter', serialized);
        }
        return next;
      },
      { replace: true },
    );
    setDraftValue('');
    setPage(1);
  };

  const removeFilterRule = (rawToRemove: string) => {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        const remaining = next.getAll('filter').filter((f) => f !== rawToRemove);
        next.delete('filter');
        for (const f of remaining) {
          next.append('filter', f);
        }
        return next;
      },
      { replace: true },
    );
    setPage(1);
  };

  const resetAdvancedFilters = () => {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        for (const key of [
          'department',
          'has_other_mailbox',
          'has_telephone',
          'has_mobile',
          'has_mail',
          'has_avatar',
          'has_telegram',
          'filter',
        ]) {
          next.delete(key);
        }
        return next;
      },
      { replace: true },
    );
    setPage(1);
  };

  const togglePinnedColumn = (key: string) => {
    setPinnedColumns((prev) => {
      const next = prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key];
      try {
        window.localStorage.setItem(PINNED_COLUMNS_STORAGE_KEY, JSON.stringify(next));
      } catch {
        // Ignore storage errors in restricted environments.
      }
      return next;
    });
  };

  const resetPinnedColumns = () => {
    setPinnedColumns([]);
    try {
      window.localStorage.removeItem(PINNED_COLUMNS_STORAGE_KEY);
    } catch {
      // Ignore storage errors.
    }
  };

  useEffect(() => {
    if (!columnsOpen) return;
    const handleClickOutside = (e: MouseEvent) => {
      if (columnsMenuRef.current && !columnsMenuRef.current.contains(e.target as Node)) {
        setColumnsOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, [columnsOpen]);

  const showPOSIX =
    Boolean(me?.capabilities.posix_enabled) &&
    (fieldAllowed(me?.policy.visible_fields, 'posix') || fieldAllowed(me?.policy.visible_fields, 'uidNumber'));

  const canFilterField = (key: string) => isUserFieldAvailable(key, me?.policy, me?.capabilities);

  const effectiveDepartment = canFilterField('department') ? department : '';
  const effectiveOtherMailbox: PresenceFilter = canFilterField('otherMailbox') ? hasOtherMailbox : '';
  const effectiveTelephone: PresenceFilter = canFilterField('telephoneNumber') ? hasTelephone : '';
  const effectiveMobile: PresenceFilter = canFilterField('mobile') ? hasMobile : '';
  const effectiveMail: PresenceFilter = canFilterField('mail') ? hasMail : '';
  const effectiveAvatar: PresenceFilter = canFilterField('avatar') ? hasAvatar : '';
  const effectiveTelegram: PresenceFilter = canFilterField('telegram') ? hasTelegram : '';

  const visibleRules = useMemo(
    () => parsedRules.filter((r) => isUserFieldAvailable(r.field, me?.policy, me?.capabilities)),
    [parsedRules, me?.policy, me?.capabilities],
  );
  const serializedRules = useMemo(() => visibleRules.map((r) => r.raw), [visibleRules]);

  const q = useQuery({
    queryKey: [
      'users',
      {
        search,
        scope,
        status,
        posix: showPOSIX ? posix : '',
        department: effectiveDepartment,
        has_other_mailbox: effectiveOtherMailbox,
        has_telephone: effectiveTelephone,
        has_mobile: effectiveMobile,
        has_mail: effectiveMail,
        has_avatar: effectiveAvatar,
        has_telegram: effectiveTelegram,
        filters: serializedRules,
        page,
        pageSize,
      },
    ],
    queryFn: () =>
      api.listUsers({
        search,
        scope,
        status,
        posix: showPOSIX ? posix : undefined,
        department: effectiveDepartment || undefined,
        has_other_mailbox: effectiveOtherMailbox || undefined,
        has_telephone: effectiveTelephone || undefined,
        has_mobile: effectiveMobile || undefined,
        has_mail: effectiveMail || undefined,
        has_avatar: effectiveAvatar || undefined,
        has_telegram: effectiveTelegram || undefined,
        filters: serializedRules.length > 0 ? serializedRules : undefined,
        page,
        page_size: pageSize,
      }),
    enabled: Boolean(me),
  });

  // Accumulate distinct non-empty department values from fetched pages for datalist autocomplete.
  useEffect(() => {
    const items = q.data?.items;
    if (!items || items.length === 0) return;
    setKnownDepartments((prev) => {
      const seen = new Set(prev);
      let changed = false;
      for (const u of items) {
        const d = (u.department ?? '').trim();
        if (d && !seen.has(d)) {
          seen.add(d);
          changed = true;
        }
      }
      if (!changed) return prev;
      return Array.from(seen).sort((a, b) => a.localeCompare(b));
    });
  }, [q.data?.items]);

  const availableCustomFields = useMemo(
    () =>
      USER_FILTER_FIELDS.filter(
        (f) => f.supportsTextOps && isUserFieldAvailable(f.key, me?.policy, me?.capabilities),
      ),
    [me?.policy, me?.capabilities],
  );

  useEffect(() => {
    if (availableCustomFields.length > 0 && !availableCustomFields.some((f) => f.key === draftField)) {
      setDraftField(availableCustomFields[0].key);
    }
  }, [availableCustomFields, draftField]);

  const availableTableColumns = useMemo(
    () =>
      USER_FILTER_FIELDS.filter(
        (f) => f.tableColumn && isUserFieldAvailable(f.key, me?.policy, me?.capabilities),
      ),
    [me?.policy, me?.capabilities],
  );

  if (!me) return null;

  const otherMailboxLabel = resolveLocalizedLabel(
    me.ui?.fields?.other_mailbox?.label,
    i18n.language,
    t('users.otherMailbox'),
  );

  const getFieldLabel = (key: string): string => {
    if (key === 'otherMailbox') return otherMailboxLabel;
    const meta = getUserFieldMeta(key);
    return meta ? t(meta.labelKey) : key;
  };

  // Automatically reveal columns for actively filtered optional fields alongside manually pinned columns.
  const autoColumnSet = new Set<string>();
  if (effectiveDepartment) autoColumnSet.add('department');
  if (effectiveOtherMailbox) autoColumnSet.add('otherMailbox');
  if (effectiveTelephone) autoColumnSet.add('telephoneNumber');
  if (effectiveMobile) autoColumnSet.add('mobile');
  if (effectiveTelegram) autoColumnSet.add('telegram');
  for (const r of visibleRules) {
    const meta = getUserFieldMeta(r.field);
    if (meta?.tableColumn) autoColumnSet.add(meta.key);
  }

  const activeExtraColumns = availableTableColumns.filter(
    (col) => autoColumnSet.has(col.key) || pinnedColumns.includes(col.key),
  );

  const hasQuickFilterSupport =
    canFilterField('department') ||
    canFilterField('otherMailbox') ||
    canFilterField('telephoneNumber') ||
    canFilterField('mobile') ||
    canFilterField('mail') ||
    canFilterField('avatar') ||
    canFilterField('telegram') ||
    availableCustomFields.length > 0;

  const activeChips: { id: string; label: string; onRemove: () => void }[] = [];
  if (effectiveDepartment) {
    activeChips.push({
      id: 'department',
      label: `${getFieldLabel('department')}: ${effectiveDepartment}`,
      onRemove: () => updateParam('department', ''),
    });
  }
  const addPresenceChip = (param: string, fieldKey: string, val: PresenceFilter, presentLbl: string, emptyLbl: string) => {
    if (!val) return;
    activeChips.push({
      id: param,
      label: `${getFieldLabel(fieldKey)}: ${val === 'with' ? presentLbl : emptyLbl}`,
      onRemove: () => updateParam(param, ''),
    });
  };
  addPresenceChip('has_other_mailbox', 'otherMailbox', effectiveOtherMailbox, t('users.filterPresent'), t('users.filterEmpty'));
  addPresenceChip('has_telephone', 'telephoneNumber', effectiveTelephone, t('users.filterPresent'), t('users.filterEmpty'));
  addPresenceChip('has_mobile', 'mobile', effectiveMobile, t('users.filterPresent'), t('users.filterEmpty'));
  addPresenceChip('has_mail', 'mail', effectiveMail, t('users.filterPresent'), t('users.filterEmpty'));
  addPresenceChip('has_avatar', 'avatar', effectiveAvatar, t('users.filterAvatarPresent'), t('users.filterAvatarEmpty'));
  addPresenceChip('has_telegram', 'telegram', effectiveTelegram, t('users.filterPresent'), t('users.filterEmpty'));

  for (const r of visibleRules) {
    const opLabel =
      r.op === 'contains'
        ? t('users.filterOpContains').toLowerCase()
        : r.op === 'equals'
          ? t('users.filterOpEquals').toLowerCase()
          : r.op === 'present'
            ? t('users.filterOpPresent')
            : t('users.filterOpEmpty');
    activeChips.push({
      id: `rule:${r.raw}`,
      label:
        r.op === 'contains' || r.op === 'equals'
          ? `${getFieldLabel(r.field)} ${opLabel} «${r.value}»`
          : `${getFieldLabel(r.field)}: ${opLabel}`,
      onRemove: () => removeFilterRule(r.raw),
    });
  }

  const activeAdvancedCount = activeChips.length;
  const colSpan = (showPOSIX ? 6 : 5) + activeExtraColumns.length;
  const canAddDraft =
    Boolean(draftField) && (draftOp === 'present' || draftOp === 'empty' || draftValue.trim().length > 0);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-bold text-slate-900">{t('users.title')}</h1>
        {hasCap(me.policy, 'users', 'create') && (
          <Link
            to="/users/new"
            className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700"
          >
            <UserPlus className="h-4 w-4" />
            <span>{t('users.createButton')}</span>
          </Link>
        )}
      </div>

      {/* Filters Toolbar */}
      <div className="space-y-3 rounded-xl border border-slate-200 bg-white p-3 shadow-2xs">
        <div className="flex flex-wrap gap-3">
          <div className="relative flex-1 min-w-60">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => updateParam('search', e.target.value)}
              placeholder={t('users.searchPlaceholder')}
              className="w-full rounded-lg border border-slate-300 py-2 pl-9 pr-3 text-sm focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-100"
            />
          </div>
          <select
            aria-label={t('users.scopeOrganization')}
            value={scope}
            onChange={(e) => updateParam('scope', e.target.value, 'organization')}
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-700 focus:border-indigo-500 focus:outline-none"
          >
            <option value="organization">{t('users.scopeOrganization')}</option>
            <option value="all">{t('users.scopeAll')}</option>
            <option value="system">{t('users.scopeSystem')}</option>
          </select>
          <select
            aria-label={t('users.status')}
            value={status}
            onChange={(e) => updateParam('status', e.target.value)}
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-700 focus:border-indigo-500 focus:outline-none"
          >
            <option value="">{t('users.statusAll')}</option>
            <option value="enabled">{t('users.statusEnabled')}</option>
            <option value="disabled">{t('users.statusDisabled')}</option>
            <option value="locked">{t('users.statusLocked')}</option>
          </select>
          {showPOSIX && (
            <select
              aria-label={t('users.posixColumn')}
              value={posix}
              onChange={(e) => updateParam('posix', e.target.value)}
              className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-700 focus:border-indigo-500 focus:outline-none"
            >
              <option value="">{t('users.posixAll')}</option>
              <option value="with">{t('users.posixWith')}</option>
              <option value="without">{t('users.posixWithout')}</option>
            </select>
          )}
          {hasQuickFilterSupport && (
            <button
              type="button"
              aria-expanded={filtersOpen}
              onClick={() => setFiltersOpen((v) => !v)}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-sm font-medium transition-colors ${
                filtersOpen || activeAdvancedCount > 0
                  ? 'border-indigo-300 bg-indigo-50 text-indigo-700'
                  : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
              }`}
            >
              <SlidersHorizontal className="h-4 w-4" />
              <span>{t('users.filtersBtn')}</span>
              {activeAdvancedCount > 0 && (
                <span className="rounded-full bg-indigo-600 px-1.5 py-0.5 text-[11px] font-semibold leading-none text-white">
                  {activeAdvancedCount}
                </span>
              )}
            </button>
          )}
          {availableTableColumns.length > 0 && (
            <div ref={columnsMenuRef} className="relative">
              <button
                type="button"
                aria-expanded={columnsOpen}
                onClick={() => setColumnsOpen((v) => !v)}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-sm font-medium transition-colors ${
                  columnsOpen || pinnedColumns.length > 0
                    ? 'border-indigo-300 bg-indigo-50 text-indigo-700'
                    : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                }`}
              >
                <Columns3 className="h-4 w-4" />
                <span>{t('users.columnsBtn')}</span>
              </button>
              {columnsOpen && (
                <div className="absolute right-0 z-30 mt-1.5 w-64 rounded-xl border border-slate-200 bg-white p-3 shadow-lg space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                      {t('users.columnsBtn')}
                    </span>
                    {pinnedColumns.length > 0 && (
                      <button
                        type="button"
                        onClick={resetPinnedColumns}
                        className="text-xs font-medium text-indigo-600 hover:underline"
                      >
                        {t('users.columnsReset')}
                      </button>
                    )}
                  </div>
                  <p className="text-[11px] text-slate-500">{t('users.columnsAutoHint')}</p>
                  <div className="max-h-60 space-y-1 overflow-y-auto pt-1">
                    {availableTableColumns.map((col) => {
                      const isAuto = autoColumnSet.has(col.key);
                      const isPinned = pinnedColumns.includes(col.key);
                      return (
                        <label
                          key={col.key}
                          className="flex items-center gap-2 rounded px-1.5 py-1 text-xs text-slate-700 hover:bg-slate-50 cursor-pointer"
                        >
                          <input
                            type="checkbox"
                            checked={isAuto || isPinned}
                            disabled={isAuto}
                            onChange={() => togglePinnedColumn(col.key)}
                            className="accent-indigo-600"
                          />
                          <span className="truncate">{getFieldLabel(col.key)}</span>
                        </label>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Collapsible Advanced Filters Panel */}
        {filtersOpen && hasQuickFilterSupport && (
          <div className="border-t border-slate-200 pt-3 space-y-4">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {canFilterField('department') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">
                    {getFieldLabel('department')}
                  </label>
                  <input
                    type="text"
                    list="users-department-suggestions"
                    aria-label={getFieldLabel('department')}
                    value={effectiveDepartment}
                    onChange={(e) => updateParam('department', e.target.value)}
                    placeholder={t('users.filterDepartmentPlaceholder')}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm focus:border-indigo-500 focus:outline-none"
                  />
                  {knownDepartments.length > 0 && (
                    <datalist id="users-department-suggestions">
                      {knownDepartments.map((d) => (
                        <option key={d} value={d} />
                      ))}
                    </datalist>
                  )}
                </div>
              )}

              {canFilterField('otherMailbox') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">
                    {otherMailboxLabel}
                  </label>
                  <select
                    aria-label={otherMailboxLabel}
                    value={effectiveOtherMailbox}
                    onChange={(e) => updateParam('has_other_mailbox', e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-700 focus:border-indigo-500 focus:outline-none"
                  >
                    <option value="">{t('users.filterAny')}</option>
                    <option value="with">{t('users.filterPresent')}</option>
                    <option value="without">{t('users.filterEmpty')}</option>
                  </select>
                </div>
              )}

              {canFilterField('telephoneNumber') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">
                    {getFieldLabel('telephoneNumber')}
                  </label>
                  <select
                    aria-label={getFieldLabel('telephoneNumber')}
                    value={effectiveTelephone}
                    onChange={(e) => updateParam('has_telephone', e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-700 focus:border-indigo-500 focus:outline-none"
                  >
                    <option value="">{t('users.filterAny')}</option>
                    <option value="with">{t('users.filterPresent')}</option>
                    <option value="without">{t('users.filterEmpty')}</option>
                  </select>
                </div>
              )}

              {canFilterField('mobile') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">
                    {getFieldLabel('mobile')}
                  </label>
                  <select
                    aria-label={getFieldLabel('mobile')}
                    value={effectiveMobile}
                    onChange={(e) => updateParam('has_mobile', e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-700 focus:border-indigo-500 focus:outline-none"
                  >
                    <option value="">{t('users.filterAny')}</option>
                    <option value="with">{t('users.filterPresent')}</option>
                    <option value="without">{t('users.filterEmpty')}</option>
                  </select>
                </div>
              )}

              {canFilterField('mail') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">
                    {getFieldLabel('mail')}
                  </label>
                  <select
                    aria-label={getFieldLabel('mail')}
                    value={effectiveMail}
                    onChange={(e) => updateParam('has_mail', e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-700 focus:border-indigo-500 focus:outline-none"
                  >
                    <option value="">{t('users.filterAny')}</option>
                    <option value="with">{t('users.filterPresent')}</option>
                    <option value="without">{t('users.filterEmpty')}</option>
                  </select>
                </div>
              )}

              {canFilterField('avatar') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">
                    {getFieldLabel('avatar')}
                  </label>
                  <select
                    aria-label={getFieldLabel('avatar')}
                    value={effectiveAvatar}
                    onChange={(e) => updateParam('has_avatar', e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-700 focus:border-indigo-500 focus:outline-none"
                  >
                    <option value="">{t('users.filterAny')}</option>
                    <option value="with">{t('users.filterAvatarPresent')}</option>
                    <option value="without">{t('users.filterAvatarEmpty')}</option>
                  </select>
                </div>
              )}

              {canFilterField('telegram') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">
                    {getFieldLabel('telegram')}
                  </label>
                  <select
                    aria-label={getFieldLabel('telegram')}
                    value={effectiveTelegram}
                    onChange={(e) => updateParam('has_telegram', e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-700 focus:border-indigo-500 focus:outline-none"
                  >
                    <option value="">{t('users.filterAny')}</option>
                    <option value="with">{t('users.filterPresent')}</option>
                    <option value="without">{t('users.filterEmpty')}</option>
                  </select>
                </div>
              )}
            </div>

            {/* Generic Additional Attribute Filter Builder */}
            {availableCustomFields.length > 0 && (
              <div className="border-t border-slate-100 pt-3 space-y-2">
                <span className="block text-xs font-semibold uppercase tracking-wide text-slate-500">
                  {t('users.filterConditionsTitle')}
                </span>
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    aria-label={t('users.filterConditionsTitle')}
                    value={draftField}
                    onChange={(e) => setDraftField(e.target.value)}
                    className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-700"
                  >
                    {availableCustomFields.map((f) => (
                      <option key={f.key} value={f.key}>
                        {getFieldLabel(f.key)}
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="Filter operator"
                    value={draftOp}
                    onChange={(e) => setDraftOp(e.target.value as UserFilterOp)}
                    className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-700"
                  >
                    <option value="contains">{t('users.filterOpContains')}</option>
                    <option value="equals">{t('users.filterOpEquals')}</option>
                    <option value="present">{t('users.filterOpPresent')}</option>
                    <option value="empty">{t('users.filterOpEmpty')}</option>
                  </select>
                  {(draftOp === 'contains' || draftOp === 'equals') && (
                    <input
                      type="text"
                      value={draftValue}
                      onChange={(e) => setDraftValue(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' && canAddDraft) {
                          e.preventDefault();
                          addFilterRule();
                        }
                      }}
                      placeholder={t('users.filterValuePlaceholder')}
                      className="min-w-44 flex-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm focus:border-indigo-500 focus:outline-none"
                    />
                  )}
                  <button
                    type="button"
                    disabled={!canAddDraft}
                    onClick={addFilterRule}
                    className="inline-flex items-center gap-1 rounded-lg bg-slate-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-40"
                  >
                    <Plus className="h-4 w-4" />
                    <span>{t('users.filterAddCondition')}</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        )}

        {/* Active Advanced Filter Chips */}
        {activeChips.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 border-t border-slate-100 pt-2.5">
            {activeChips.map((chip) => (
              <span
                key={chip.id}
                className="inline-flex items-center gap-1.5 rounded-full border border-indigo-200 bg-indigo-50 px-2.5 py-0.5 text-xs font-medium text-indigo-800"
              >
                <span>{chip.label}</span>
                <button
                  type="button"
                  aria-label={`Remove ${chip.label}`}
                  onClick={chip.onRemove}
                  className="rounded-full p-0.5 text-indigo-500 hover:bg-indigo-100 hover:text-indigo-900"
                >
                  <X className="h-3 w-3" />
                </button>
              </span>
            ))}
            <button
              type="button"
              onClick={resetAdvancedFilters}
              className="inline-flex items-center gap-1 rounded-lg px-2 py-0.5 text-xs font-medium text-slate-600 hover:bg-slate-100 hover:text-slate-900"
            >
              <RotateCcw className="h-3 w-3" />
              <span>{t('users.filtersReset')}</span>
            </button>
          </div>
        )}
      </div>

      {/* Table */}
      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-2xs">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-500">
              <tr>
                <th className="px-4 py-3">{t('users.username')}</th>
                <th className="px-4 py-3">{t('users.displayName')}</th>
                <th className="px-4 py-3">{t('users.mail')}</th>
                {activeExtraColumns.map((col) => (
                  <th key={col.key} className="px-4 py-3">
                    {getFieldLabel(col.key)}
                  </th>
                ))}
                <th className="px-4 py-3">{t('users.ou')}</th>
                {showPOSIX && <th className="px-4 py-3">{t('users.posixColumn')}</th>}
                <th className="px-4 py-3">{t('users.status')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {q.isLoading ? (
                <tr>
                  <td colSpan={colSpan} className="px-4 py-8 text-center text-slate-500">
                    {t('app.loading')}
                  </td>
                </tr>
              ) : q.isError ? (
                <tr>
                  <td colSpan={colSpan} className="px-4 py-8 text-center text-rose-700 [overflow-wrap:anywhere]">
                    {q.error instanceof Error ? q.error.message : String(q.error)}
                  </td>
                </tr>
              ) : (q.data?.items.length ?? 0) === 0 ? (
                <tr>
                  <td colSpan={colSpan} className="px-4 py-8 text-center text-slate-500">
                    {t('app.noData')}
                  </td>
                </tr>
              ) : (
                q.data!.items.map((u) => (
                  <tr key={u.id} className="hover:bg-slate-50/80 transition-colors">
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2.5">
                        <UserAvatar
                          name={u.display_name}
                          username={u.username}
                          src={u.has_avatar ? userAvatarUrl(u.id, u.avatar_etag) : null}
                          size="sm"
                        />
                        <Link to={`/users/${u.id}`} className="font-mono font-semibold text-indigo-600 hover:underline">
                          {u.username}
                        </Link>
                      </div>
                    </td>
                    <td className="px-4 py-3 text-slate-900">{u.display_name || '—'}</td>
                    <td className="px-4 py-3 text-slate-600">{u.mail || '—'}</td>
                    {activeExtraColumns.map((col) => {
                      const val = col.getValue(u);
                      return (
                        <td key={col.key} className="px-4 py-3 text-slate-600">
                          {val || <span className="text-slate-400">—</span>}
                        </td>
                      );
                    })}
                    <td className="px-4 py-3 font-mono text-xs text-slate-500 max-w-xs truncate" title={u.ou}>
                      {u.ou}
                    </td>
                    {showPOSIX && (
                      <td className="px-4 py-3 font-mono text-xs whitespace-nowrap">
                        {hasPOSIXAccount(u.posix) ? (
                          <span className="inline-flex items-center rounded bg-emerald-50 px-2 py-0.5 text-emerald-800 border border-emerald-200">
                            {u.posix?.uid_number ?? '—'} / {u.posix?.gid_number ?? '—'}
                          </span>
                        ) : (
                          <span className="text-slate-400">—</span>
                        )}
                      </td>
                    )}
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className={`rounded-full px-2 py-0.5 text-xs font-medium ${
                            u.enabled
                              ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                              : 'bg-slate-100 text-slate-600 border border-slate-200'
                          }`}
                        >
                          {u.enabled ? t('users.enabled') : t('users.disabled')}
                        </span>
                        {u.locked && (
                          <span className="inline-flex items-center gap-1 rounded-full bg-rose-50 px-2 py-0.5 text-xs font-medium text-rose-700 border border-rose-200">
                            <Lock className="h-3 w-3" />
                            {t('users.locked')}
                          </span>
                        )}
                        {u.protected && (
                          <span className="inline-flex items-center gap-1 rounded-full bg-amber-50 px-2 py-0.5 text-xs font-medium text-amber-800 border border-amber-200">
                            <Shield className="h-3 w-3" />
                            {t('users.protected')}
                          </span>
                        )}
                        {u.system && (
                          <span className="rounded-full bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-600 border border-slate-200">
                            {t('users.systemBadge')}
                          </span>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        {q.data && (
          <Pagination
            page={q.data.page}
            totalPages={q.data.total_pages}
            total={q.data.total}
            pageSize={pageSize}
            onPageChange={setPage}
            onPageSizeChange={(n) => {
              setPageSize(n);
              setPage(1);
            }}
          />
        )}
      </div>
    </div>
  );
}
