import { Link, NavLink, Outlet, useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import {
  LayoutDashboard,
  Users,
  UserPlus,
  UsersRound,
  FolderTree,
  ShieldCheck,
  LogOut,
  Languages,
  Server,
} from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { hasCap, myAvatarUrl } from '../api/client';
import { UserAvatar } from './UserAvatar';

export function AppLayout() {
  const { t, i18n } = useTranslation();
  const { me, logout } = useAuth();
  const navigate = useNavigate();

  if (!me) return null;

  const isTreeMode = me.policy.ui_mode === 'tree';
  const canCreateUser = hasCap(me.policy, 'users', 'create');
  const canReadGroups = hasCap(me.policy, 'groups', 'read');
  const canReadOUs = hasCap(me.policy, 'ous', 'read');
  const canReadRBAC = hasCap(me.policy, 'rbac', 'read');

  const toggleLang = () => {
    const next = i18n.language === 'ru' ? 'en' : 'ru';
    void i18n.changeLanguage(next);
    window.localStorage.setItem('ldapforge_lang', next);
  };

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const navClass = ({ isActive }: { isActive: boolean }) =>
    `flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
      isActive ? 'bg-indigo-600 text-white shadow-xs' : 'text-slate-300 hover:bg-slate-800 hover:text-white'
    }`;

  return (
    <div className="flex min-h-screen bg-slate-50">
      {/* Sidebar */}
      <aside className="flex w-64 shrink-0 flex-col bg-slate-900 text-slate-100">
        <div className="border-b border-slate-800 px-5 py-4">
          <Link to="/" className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-indigo-500 font-bold text-white shadow-sm">
              LF
            </div>
            <div>
              <div className="text-base font-bold tracking-tight text-white">{t('app.title')}</div>
              <div className="text-[11px] text-slate-400">
                {isTreeMode ? t('nav.treeMode') : t('nav.operatorMode')}
              </div>
            </div>
          </Link>
        </div>

        <nav className="flex-1 space-y-1 px-3 py-4">
          <NavLink to="/" end className={navClass}>
            <LayoutDashboard className="h-4 w-4" />
            <span>{t('nav.dashboard')}</span>
          </NavLink>

          {!isTreeMode && canCreateUser && (
            <NavLink to="/users/new" className={navClass}>
              <UserPlus className="h-4 w-4" />
              <span>{t('nav.createUser')}</span>
            </NavLink>
          )}

          {isTreeMode && canReadOUs && (
            <NavLink to="/ous" className={navClass}>
              <FolderTree className="h-4 w-4" />
              <span>{t('nav.ouTree')}</span>
            </NavLink>
          )}

          <NavLink to="/users" className={navClass}>
            <Users className="h-4 w-4" />
            <span>{t('nav.users')}</span>
          </NavLink>

          {canReadGroups && (
            <NavLink to="/groups" className={navClass}>
              <UsersRound className="h-4 w-4" />
              <span>{t('nav.groups')}</span>
            </NavLink>
          )}

          {isTreeMode && canReadRBAC && (
            <NavLink to="/roles" className={navClass}>
              <ShieldCheck className="h-4 w-4" />
              <span>{t('nav.roles')}</span>
            </NavLink>
          )}
        </nav>

        <div className="border-t border-slate-800 p-4 text-xs text-slate-400">
          <div className="mb-1 flex items-center gap-1.5 text-slate-300">
            <Server className="h-3.5 w-3.5 text-indigo-400" />
            <span className="font-mono uppercase">{me.capabilities.driver_name}</span>
          </div>
          <div className="truncate font-mono text-[11px] text-slate-500" title={me.directory.base_dn}>
            {me.directory.base_dn}
          </div>
          <div className="mt-2 flex flex-wrap gap-1">
            {me.policy.matched_roles.map((r) => (
              <span key={r} className="rounded bg-slate-800 px-1.5 py-0.5 text-[11px] text-indigo-300">
                {r}
              </span>
            ))}
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex flex-1 flex-col min-w-0">
        <header className="flex h-14 items-center justify-between border-b border-slate-200 bg-white px-6">
          <div className="flex items-center gap-2 text-xs text-slate-500">
            {me.capabilities.posix_enabled && (
              <span className="rounded-full bg-emerald-50 px-2.5 py-0.5 font-medium text-emerald-700 border border-emerald-200">
                RFC2307 POSIX
              </span>
            )}
            <span className="rounded-full bg-slate-100 px-2.5 py-0.5 font-medium text-slate-600">
              {me.user.auth_method.toUpperCase()}
            </span>
          </div>

          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={toggleLang}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <Languages className="h-3.5 w-3.5" />
              <span>{i18n.language.toUpperCase()}</span>
            </button>
            <div className="flex items-center gap-2.5">
              <UserAvatar
                name={me.user.display_name}
                username={me.user.username}
                src={me.user.has_avatar ? myAvatarUrl(me.user.avatar_etag) : null}
                size="sm"
              />
              <div className="text-right leading-tight">
                <div className="text-sm font-medium text-slate-900">{me.user.display_name || me.user.username}</div>
                <div className="font-mono text-[11px] text-slate-500">{me.user.username}</div>
              </div>
            </div>
            <button
              type="button"
              onClick={handleLogout}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:border-rose-200 hover:bg-rose-50 hover:text-rose-700"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span>{t('app.logout')}</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-6 overflow-x-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
