import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Search, UserPlus, Shield, Lock } from 'lucide-react';
import { api, fieldAllowed, hasCap, ObjectScope, userAvatarUrl } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { Pagination } from '../components/Pagination';
import { UserAvatar } from '../components/UserAvatar';
import { hasPOSIXAccount } from '../utils/userCreate';

function parseScope(raw: string | null): ObjectScope {
  if (raw === 'all' || raw === 'system' || raw === 'organization') {
    return raw;
  }
  return 'organization';
}

export function UsersPage() {
  const { t } = useTranslation();
  const { me } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);

  const scope = parseScope(searchParams.get('scope'));
  const status = searchParams.get('status') ?? '';
  const posix = searchParams.get('posix') ?? '';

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

  const showPOSIX =
    Boolean(me?.capabilities.posix_enabled) &&
    (fieldAllowed(me?.policy.visible_fields, 'posix') || fieldAllowed(me?.policy.visible_fields, 'uidNumber'));

  const q = useQuery({
    queryKey: ['users', { search, scope, status, posix: showPOSIX ? posix : '', page, pageSize }],
    queryFn: () => api.listUsers({ search, scope, status, posix: showPOSIX ? posix : undefined, page, page_size: pageSize }),
  });

  if (!me) return null;
  const colSpan = showPOSIX ? 6 : 5;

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

      {/* Filters */}
      <div className="flex flex-wrap gap-3 rounded-xl border border-slate-200 bg-white p-3 shadow-2xs">
        <div className="relative flex-1 min-w-60">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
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
