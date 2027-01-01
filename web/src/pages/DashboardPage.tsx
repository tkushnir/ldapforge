import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Users, UserCheck, UserX, Lock, UsersRound, UserPlus, FolderTree, ShieldCheck } from 'lucide-react';
import { api, hasCap } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { DnText } from '../components/DnText';

export function DashboardPage() {
  const { t } = useTranslation();
  const { me } = useAuth();

  const usersQ = useQuery({
    queryKey: ['users', 'summary', 'organization'],
    queryFn: () => api.listUsers({ scope: 'organization', page: 1, page_size: 200 }),
  });
  const needsExactStatusCounts = Boolean(usersQ.data && usersQ.data.total > usersQ.data.items.length);
  const enabledUsersQ = useQuery({
    queryKey: ['users', 'summary', 'organization', 'enabled'],
    queryFn: () => api.listUsers({ scope: 'organization', status: 'enabled', page: 1, page_size: 1 }),
    enabled: needsExactStatusCounts,
  });
  const disabledUsersQ = useQuery({
    queryKey: ['users', 'summary', 'organization', 'disabled'],
    queryFn: () => api.listUsers({ scope: 'organization', status: 'disabled', page: 1, page_size: 1 }),
    enabled: needsExactStatusCounts,
  });
  const lockedUsersQ = useQuery({
    queryKey: ['users', 'summary', 'organization', 'locked'],
    queryFn: () => api.listUsers({ scope: 'organization', status: 'locked', page: 1, page_size: 1 }),
    enabled: needsExactStatusCounts,
  });
  const groupsQ = useQuery({
    queryKey: ['groups', 'summary', 'organization'],
    queryFn: () => api.listGroups({ scope: 'organization', page: 1, page_size: 1 }),
    enabled: hasCap(me?.policy, 'groups', 'read'),
  });

  if (!me) return null;

  const items = usersQ.data?.items ?? [];
  const enabledCount = needsExactStatusCounts
    ? (enabledUsersQ.data?.total ?? '—')
    : usersQ.isSuccess
    ? items.filter((u) => u.enabled).length
    : '—';
  const disabledCount = needsExactStatusCounts
    ? (disabledUsersQ.data?.total ?? '—')
    : usersQ.isSuccess
    ? items.filter((u) => !u.enabled).length
    : '—';
  const lockedCount = needsExactStatusCounts
    ? (lockedUsersQ.data?.total ?? '—')
    : usersQ.isSuccess
    ? items.filter((u) => u.locked).length
    : '—';

  const cards = [
    { label: t('dashboard.totalUsers'), value: usersQ.data?.total ?? '—', icon: Users, color: 'text-indigo-600 bg-indigo-50', to: '/users' },
    { label: t('dashboard.enabledUsers'), value: enabledCount, icon: UserCheck, color: 'text-emerald-600 bg-emerald-50', to: '/users?status=enabled' },
    { label: t('dashboard.disabledUsers'), value: disabledCount, icon: UserX, color: 'text-slate-600 bg-slate-100', to: '/users?status=disabled' },
    { label: t('dashboard.lockedUsers'), value: lockedCount, icon: Lock, color: 'text-rose-600 bg-rose-50', to: '/users?status=locked' },
    ...(hasCap(me.policy, 'groups', 'read')
      ? [{ label: t('dashboard.totalGroups'), value: groupsQ.data?.total ?? '—', icon: UsersRound, color: 'text-violet-600 bg-violet-50', to: '/groups' }]
      : []),
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <h1 className="text-2xl font-bold text-slate-900">{t('dashboard.title')}</h1>
        <div className="flex flex-wrap gap-2">
          {hasCap(me.policy, 'users', 'create') && (
            <Link
              to="/users/new"
              className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700"
            >
              <UserPlus className="h-4 w-4" />
              <span>{t('nav.createUser')}</span>
            </Link>
          )}
          {me.policy.ui_mode === 'tree' && hasCap(me.policy, 'ous', 'read') && (
            <Link
              to="/ous"
              className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
            >
              <FolderTree className="h-4 w-4" />
              <span>{t('nav.ouTree')}</span>
            </Link>
          )}
        </div>
      </div>

      {/* Stat Cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
        {cards.map((c) => {
          const Icon = c.icon;
          return (
            <Link
              key={c.label}
              to={c.to}
              className="group block rounded-xl border border-slate-200 bg-white p-5 shadow-2xs transition-all hover:border-indigo-300 hover:shadow-sm focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-500 group-hover:text-indigo-600 transition-colors">{c.label}</span>
                <span className={`rounded-lg p-2 ${c.color}`}>
                  <Icon className="h-4 w-4" />
                </span>
              </div>
              <div className="mt-3 text-2xl font-bold text-slate-900">{c.value}</div>
            </Link>
          );
        })}
      </div>

      {/* Directory & Role info */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs">
          <h2 className="mb-4 text-sm font-semibold uppercase tracking-wide text-slate-500">
            {t('dashboard.driverInfo')}
          </h2>
          <dl className="space-y-2.5 text-sm">
            <div className="flex justify-between">
              <dt className="text-slate-500">{t('dashboard.driver')}</dt>
              <dd className="font-mono font-semibold text-slate-900">{me.capabilities.driver_name}</dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="shrink-0 text-slate-500">{t('dashboard.baseDN')}</dt>
              <dd className="min-w-0 text-right font-mono text-xs text-slate-800">
                <DnText dn={me.directory.base_dn} />
              </dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-500">{t('dashboard.posixMode')}</dt>
              <dd className="font-mono text-slate-800">{me.directory.posix.mode}</dd>
            </div>
            <div className="pt-2">
              <dt className="mb-2 text-xs text-slate-500">{t('dashboard.capabilities')}</dt>
              <dd className="flex flex-wrap gap-1.5">
                {me.capabilities.supports_uac && <span className="rounded bg-indigo-50 px-2 py-0.5 text-xs text-indigo-700">AD UAC</span>}
                {me.capabilities.supports_lockout && <span className="rounded bg-indigo-50 px-2 py-0.5 text-xs text-indigo-700">Lockout Unlock</span>}
                {me.capabilities.supports_must_change_password && <span className="rounded bg-indigo-50 px-2 py-0.5 text-xs text-indigo-700">MustChangePwd</span>}
                {me.capabilities.supports_account_expires && <span className="rounded bg-indigo-50 px-2 py-0.5 text-xs text-indigo-700">AccountExpires</span>}
                {me.capabilities.posix_enabled && <span className="rounded bg-emerald-50 px-2 py-0.5 text-xs text-emerald-700">RFC2307 POSIX</span>}
                {me.capabilities.posix_enabled && me.directory.posix.user_private_group && (
                  <span className="rounded bg-emerald-50 px-2 py-0.5 text-xs text-emerald-700">UPG (GID=UID)</span>
                )}
                {me.capabilities.supports_avatar && (
                  <span className="rounded bg-sky-50 px-2 py-0.5 text-xs text-sky-700">Avatars</span>
                )}
                {me.capabilities.supports_telegram && (
                  <span className="rounded bg-sky-50 px-2 py-0.5 text-xs text-sky-700">Telegram</span>
                )}
                {me.capabilities.group_kinds.map((k) => (
                  <span key={k} className="rounded bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-700">{k}</span>
                ))}
              </dd>
            </div>
          </dl>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500">
              {t('dashboard.activeRoles')}
            </h2>
            {hasCap(me.policy, 'rbac', 'read') && (
              <Link to="/roles" className="inline-flex items-center gap-1 text-xs font-medium text-indigo-600 hover:underline">
                <ShieldCheck className="h-3.5 w-3.5" />
                {t('nav.roles')}
              </Link>
            )}
          </div>
          <dl className="space-y-2.5 text-sm">
            <div className="flex justify-between">
              <dt className="text-slate-500">{t('dashboard.uiMode')}</dt>
              <dd className="font-mono font-medium text-slate-900">{me.policy.ui_mode}</dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="shrink-0 text-slate-500">{t('dashboard.allowedOUs')}</dt>
              <dd className="min-w-0 space-y-1 text-right font-mono text-xs text-slate-800">
                {me.policy.allowed_ous.map((ou) => (
                  <div key={ou}>{ou.includes('=') ? <DnText dn={ou} /> : ou}</div>
                ))}
              </dd>
            </div>
            <div className="pt-2">
              <dt className="mb-1.5 text-xs text-slate-500">Matched roles</dt>
              <dd className="flex flex-wrap gap-1.5">
                {me.policy.matched_roles.map((r) => (
                  <span key={r} className="rounded-full bg-slate-900 px-2.5 py-0.5 text-xs font-medium text-white">
                    {r}
                  </span>
                ))}
              </dd>
            </div>
          </dl>
        </div>
      </div>
    </div>
  );
}
