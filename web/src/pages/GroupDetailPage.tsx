import React, { useState, useEffect } from 'react';
import { useParams, useNavigate, Link } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import {
  ArrowLeft,
  Shield,
  Trash2,
  UserPlus,
  UsersRound,
  User as UserIcon,
  Monitor,
  Box,
  FolderInput,
  Plus,
  X,
  CheckCircle2,
  AlertCircle,
} from 'lucide-react';
import {
  ADGroupCategory,
  ADGroupScope,
  api,
  APIError,
  hasCap,
  MemberRef,
  ObjectScope,
  OUNode,
} from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { ConfirmDeleteModal } from '../components/ConfirmDeleteModal';
import { DnText } from '../components/DnText';
import { GroupBadges } from '../components/GroupBadges';
import { Pagination } from '../components/Pagination';
import { isValidEmail } from '../utils/fields';
import { isADScopeNestingAllowed } from '../utils/groups';

function flattenOUs(nodes: OUNode[]): OUNode[] {
  const out: OUNode[] = [];
  const walk = (n: OUNode) => {
    out.push(n);
    n.children?.forEach(walk);
  };
  nodes.forEach(walk);
  return out;
}

export function GroupDetailPage() {
  const { id = '' } = useParams();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { t } = useTranslation();
  const { me } = useAuth();

  const isOperator = me?.policy.ui_mode === 'operator';
  const supportsADGroupTypes = Boolean(me?.capabilities.supports_ad_group_types);
  const supportsNestedGroups = Boolean(me?.capabilities.supports_nested_groups);
  const supportsGroupMail = Boolean(me?.capabilities.supports_group_mail);
  const canManageAnyGroup =
    hasCap(me?.policy, 'groups', 'manage_members') || hasCap(me?.policy, 'users', 'manage_groups');
  const canToggleSystemGroups = !isOperator && canManageAnyGroup;

  const groupQ = useQuery({
    queryKey: ['group', id],
    queryFn: () => api.getGroup(id),
    enabled: Boolean(id),
  });

  const [membersTab, setMembersTab] = useState<'direct' | 'effective'>('direct');
  const [addKind, setAddKind] = useState<'users' | 'groups'>('users');
  const [userSearch, setUserSearch] = useState('');
  const [nestedGroupSearch, setNestedGroupSearch] = useState('');
  const [showSystemChildGroups, setShowSystemChildGroups] = useState(false);
  const [showSystemParentGroups, setShowSystemParentGroups] = useState(false);
  const [selectedParentGroupID, setSelectedParentGroupID] = useState('');
  const [effPage, setEffPage] = useState(1);
  const [effPageSize, setEffPageSize] = useState(25);

  const g = groupQ.data;
  const canManage = Boolean(g?.can_manage_members);
  const canMove = g ? (g.can_move ?? (hasCap(me?.policy, 'groups', 'move') && !g.protected)) : false;

  const usersQ = useQuery({
    queryKey: ['users', 'picker', userSearch],
    queryFn: () => api.listUsers({ search: userSearch, page_size: 20 }),
    enabled: canManage && addKind === 'users',
  });

  const childGroupScope: ObjectScope = canToggleSystemGroups && showSystemChildGroups ? 'all' : 'organization';
  const childGroupsQ = useQuery({
    queryKey: ['groups', 'nested-child-picker', childGroupScope, nestedGroupSearch],
    queryFn: () =>
      api.listGroups({
        search: nestedGroupSearch || undefined,
        scope: childGroupScope,
        page_size: 50,
      }),
    enabled: supportsNestedGroups && canManage && addKind === 'groups',
    placeholderData: (prev) => prev,
  });

  const parentGroupScope: ObjectScope = canToggleSystemGroups && showSystemParentGroups ? 'all' : 'organization';
  const assignableParentsQ = useQuery({
    queryKey: ['groups', 'assignable-parents', parentGroupScope],
    queryFn: () => api.listGroups({ assignable: true, scope: parentGroupScope, page_size: 200 }),
    enabled: supportsNestedGroups && canManageAnyGroup && Boolean(g) && g?.group_scope !== 'builtin_local',
    placeholderData: (prev) => prev,
  });

  const effectiveMembersQ = useQuery({
    queryKey: ['group', id, 'effective-members', effPage, effPageSize],
    queryFn: () => api.listEffectiveGroupMembers(id, { page: effPage, page_size: effPageSize }),
    enabled: supportsNestedGroups && Boolean(id) && membersTab === 'effective',
  });

  const ouTreeQ = useQuery({
    queryKey: ['ouTree'],
    queryFn: api.ouTree,
    enabled: canMove && Boolean(me?.capabilities.supports_ou_tree),
  });

  const [description, setDescription] = useState('');
  const [mail, setMail] = useState('');
  const [groupCategory, setGroupCategory] = useState<ADGroupCategory>('security');
  const [groupScope, setGroupScope] = useState<ADGroupScope>('global');
  const [gidNumber, setGidNumber] = useState('');
  const [moveTargetOU, setMoveTargetOU] = useState('');
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!g) return;
    setDescription(g.description || '');
    setMail(g.mail || '');
    setGroupCategory(g.group_category || 'security');
    setGroupScope(g.group_scope || 'global');
    setGidNumber(g.gid_number != null ? String(g.gid_number) : '');
    setMoveTargetOU(g.ou || '');
  }, [g]);

  useEffect(() => {
    setMembersTab('direct');
    setEffPage(1);
    setSelectedParentGroupID('');
    setNotice(null);
  }, [id]);

  if (!me) return null;
  if (groupQ.isLoading) return <div className="py-12 text-center text-slate-500">{t('app.loading')}</div>;
  if (groupQ.error || !g) {
    return <div className="rounded-xl border border-rose-200 bg-rose-50 p-6 text-rose-800">Group not found</div>;
  }

  const canUpdate = g.can_update ?? (hasCap(me.policy, 'groups', 'update') && !g.protected);
  const canDelete = g.can_delete ?? (hasCap(me.policy, 'groups', 'delete') && !g.protected);
  const isBuiltinLocal = g.group_scope === 'builtin_local';
  const showADTypeFields = supportsADGroupTypes && Boolean(g.group_category || g.group_scope);
  const canEditADType = canUpdate && !isBuiltinLocal;
  const currentScope = g.group_scope || 'global';

  const run = async (fn: () => Promise<void>, okMsg: string) => {
    setNotice(null);
    setBusy(true);
    try {
      await fn();
      await qc.invalidateQueries({ queryKey: ['group', id] });
      await qc.invalidateQueries({ queryKey: ['groups'] });
      setNotice({ kind: 'ok', text: okMsg });
    } catch (e) {
      setNotice({ kind: 'err', text: e instanceof APIError ? e.message : String(e) });
    } finally {
      setBusy(false);
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedMail = mail.trim();
    if (supportsGroupMail && trimmedMail && !isValidEmail(trimmedMail)) {
      setNotice({ kind: 'err', text: t('users.invalidEmail', { field: t('groups.mail') }) });
      return;
    }
    const payload: Record<string, unknown> = { description };
    if (supportsGroupMail) {
      payload.mail = trimmedMail;
    }
    if (showADTypeFields && canEditADType) {
      if (groupCategory !== g.group_category) {
        payload.group_category = groupCategory;
      }
      if (groupScope !== g.group_scope) {
        payload.group_scope = groupScope;
      }
    }
    if (gidNumber) payload.gid_number = Number(gidNumber);
    await run(() => api.updateGroup(id, payload).then(() => undefined), t('groups.saved'));
  };

  const handleMove = async () => {
    if (!moveTargetOU || moveTargetOU === g.ou) return;
    setNotice(null);
    setBusy(true);
    try {
      const moved = await api.moveGroup(id, moveTargetOU);
      await qc.invalidateQueries({ queryKey: ['groups'] });
      navigate(`/groups/${moved.id}`, { replace: true });
      setNotice({ kind: 'ok', text: t('groups.movedOk') });
    } catch (e) {
      setNotice({ kind: 'err', text: e instanceof APIError ? e.message : String(e) });
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (typed: string) => {
    setBusy(true);
    try {
      await api.deleteGroup(id, typed);
      await qc.invalidateQueries({ queryKey: ['groups'] });
      navigate('/groups', { replace: true });
    } catch (e) {
      setNotice({ kind: 'err', text: e instanceof APIError ? e.message : String(e) });
      setDeleteOpen(false);
    } finally {
      setBusy(false);
    }
  };

  const allOUs = ouTreeQ.data ? flattenOUs(ouTreeQ.data.tree) : [];
  const selfDNLower = g.dn.toLowerCase();
  const existingMemberDNs = new Set((g.members ?? []).map((m) => m.dn.toLowerCase()));
  const existingParentDNs = new Set((g.member_of ?? []).map((pg) => pg.dn.toLowerCase()));

  const userCandidates = (usersQ.data?.items ?? []).filter((u) => !existingMemberDNs.has(u.dn.toLowerCase()));

  const groupCandidates = (childGroupsQ.data?.items ?? [])
    .filter(
      (cg) =>
        (childGroupScope === 'all' || !cg.system) &&
        cg.dn.toLowerCase() !== selfDNLower &&
        !existingMemberDNs.has(cg.dn.toLowerCase()),
    )
    .sort((a, b) => Number(Boolean(a.system)) - Number(Boolean(b.system)));

  const assignableParentCandidates = (assignableParentsQ.data?.items ?? [])
    .filter(
      (pg) =>
        (parentGroupScope === 'all' || !pg.system) &&
        pg.dn.toLowerCase() !== selfDNLower &&
        !existingParentDNs.has(pg.dn.toLowerCase()) &&
        isADScopeNestingAllowed(pg.group_scope, g.group_scope),
    )
    .sort((a, b) => Number(Boolean(a.system)) - Number(Boolean(b.system)));

  const hasAssignableParentSystemGroups = Boolean(assignableParentsQ.data?.has_assignable_system_groups);
  const showParentSystemToggle =
    canToggleSystemGroups && (showSystemParentGroups || hasAssignableParentSystemGroups);

  const handleToggleParentSystemGroups = (checked: boolean) => {
    setShowSystemParentGroups(checked);
    if (!checked && selectedParentGroupID) {
      const picked = (assignableParentsQ.data?.items ?? []).find((pg) => pg.id === selectedParentGroupID);
      if (!picked || picked.system) {
        setSelectedParentGroupID('');
      }
    }
  };

  const renderMemberIdentity = (m: MemberRef) => {
    if (m.object_type === 'group') {
      return (
        <div className="flex flex-wrap items-center gap-2">
          <UsersRound className="h-4 w-4 shrink-0 text-indigo-500" />
          {m.id ? (
            <Link to={`/groups/${m.id}`} className="font-medium text-indigo-600 hover:underline">
              {m.display_name || m.username}
            </Link>
          ) : (
            <span className="font-medium text-slate-800">{m.display_name || m.username}</span>
          )}
          <span className="rounded bg-indigo-50 px-1.5 py-0.5 text-[10px] font-medium text-indigo-700 border border-indigo-200">
            {t('groups.objectTypeGroup')}
          </span>
          <GroupBadges category={m.group_category} scope={m.group_scope} compact />
        </div>
      );
    }
    if (m.object_type === 'computer') {
      return (
        <div className="flex flex-wrap items-center gap-2">
          <Monitor className="h-4 w-4 shrink-0 text-slate-500" />
          <span className="font-mono font-medium text-slate-800">{m.username}</span>
          <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-medium text-slate-600 border border-slate-200">
            {t('groups.objectTypeComputer')}
          </span>
        </div>
      );
    }
    if (m.object_type === 'other') {
      return (
        <div className="flex flex-wrap items-center gap-2">
          <Box className="h-4 w-4 shrink-0 text-slate-400" />
          <span className="font-mono font-medium text-slate-800">{m.display_name || m.username}</span>
          <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-medium text-slate-600 border border-slate-200">
            {t('groups.objectTypeOther')}
          </span>
        </div>
      );
    }
    return (
      <div className="flex flex-wrap items-center gap-2">
        <UserIcon className="h-4 w-4 shrink-0 text-slate-400" />
        {m.id ? (
          <Link to={`/users/${m.id}`} className="font-mono font-medium text-indigo-600 hover:underline">
            {m.username}
          </Link>
        ) : (
          <span className="font-mono font-medium text-slate-800">{m.username}</span>
        )}
        {m.display_name && m.display_name !== m.username && (
          <span className="text-slate-600">{m.display_name}</span>
        )}
        {m.email && <span className="text-xs text-slate-400">{m.email}</span>}
      </div>
    );
  };

  const hasSidebar = supportsNestedGroups || (canMove && allOUs.length > 0);

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex min-w-0 items-start gap-3">
          <Link to="/groups" className="mt-1 shrink-0 rounded-lg border border-slate-200 bg-white p-2 text-slate-600 hover:bg-slate-50">
            <ArrowLeft className="h-4 w-4" />
          </Link>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-2xl font-bold text-slate-900">{g.name}</h1>
              <GroupBadges
                category={g.group_category}
                scope={g.group_scope}
                fallbackKind={g.kind}
              />
              {g.protected && (
                <span className="inline-flex items-center gap-1 rounded-full bg-amber-50 px-2.5 py-0.5 text-xs font-medium text-amber-800 border border-amber-200">
                  <Shield className="h-3 w-3" /> {t('users.protected')}
                </span>
              )}
              {g.system && (
                <span className="rounded-full bg-slate-100 px-2.5 py-0.5 text-xs font-medium text-slate-600 border border-slate-200">
                  {t('groups.systemBadge')}
                </span>
              )}
            </div>
            <p className="mt-1 font-mono text-xs text-slate-500">
              <DnText dn={g.dn} />
            </p>
          </div>
        </div>
        {canDelete && (
          <button
            type="button"
            onClick={() => setDeleteOpen(true)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-2 text-sm font-medium text-white hover:bg-rose-700"
          >
            <Trash2 className="h-4 w-4" />
            {t('groups.deleteGroup')}
          </button>
        )}
      </div>

      {notice && (
        <div
          className={`flex items-center gap-2 rounded-lg border px-4 py-3 text-sm ${
            notice.kind === 'ok'
              ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
              : 'border-rose-200 bg-rose-50 text-rose-800'
          }`}
        >
          {notice.kind === 'ok' ? <CheckCircle2 className="h-4 w-4 shrink-0" /> : <AlertCircle className="h-4 w-4 shrink-0" />}
          <span className="min-w-0 [overflow-wrap:anywhere]">{notice.text}</span>
        </div>
      )}

      <div className={hasSidebar ? 'grid gap-6 lg:grid-cols-3' : 'space-y-6'}>
        <div className={hasSidebar ? 'min-w-0 space-y-6 lg:col-span-2' : 'space-y-6'}>
          {/* Group metadata */}
          <form onSubmit={handleSave} className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs space-y-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <div className={!supportsGroupMail && !g.mail ? 'sm:col-span-2' : ''}>
                <label className="mb-1 block text-xs font-medium text-slate-700">{t('groups.description')}</label>
                <input
                  type="text"
                  disabled={!canUpdate}
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                />
              </div>
              {(supportsGroupMail || Boolean(g.mail)) && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('groups.mail')}</label>
                  <input
                    type="email"
                    disabled={!canUpdate || !supportsGroupMail}
                    value={mail}
                    onChange={(e) => setMail(e.target.value)}
                    placeholder={t('groups.mailPlaceholder')}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </div>
              )}
              {showADTypeFields && (
                <>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-slate-700">{t('groups.category')}</label>
                    <select
                      aria-label={t('groups.category')}
                      disabled={!canEditADType}
                      value={groupCategory}
                      onChange={(e) => setGroupCategory(e.target.value as ADGroupCategory)}
                      className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                    >
                      <option value="security">{t('groups.categorySecurity')}</option>
                      <option value="distribution">{t('groups.categoryDistribution')}</option>
                    </select>
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-slate-700">{t('groups.adScope')}</label>
                    <select
                      aria-label={t('groups.adScope')}
                      disabled={!canEditADType}
                      value={groupScope}
                      onChange={(e) => setGroupScope(e.target.value as ADGroupScope)}
                      className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                    >
                      {isBuiltinLocal ? (
                        <option value="builtin_local">{t('groups.scopeBuiltinLocal')}</option>
                      ) : (
                        <>
                          <option value="global" disabled={currentScope === 'domain_local'}>
                            {t('groups.scopeGlobal')}
                          </option>
                          <option value="domain_local" disabled={currentScope === 'global'}>
                            {t('groups.scopeDomainLocal')}
                          </option>
                          <option value="universal">{t('groups.scopeUniversal')}</option>
                        </>
                      )}
                    </select>
                    {canEditADType && (currentScope === 'global' || currentScope === 'domain_local') && (
                      <p className="mt-1 text-[11px] text-slate-500">{t('groups.scopeConversionHint')}</p>
                    )}
                  </div>
                </>
              )}
              {(me.capabilities.posix_enabled || g.kind === 'posixGroup') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('groups.gidNumber')}</label>
                  <input
                    type="number"
                    disabled={!canUpdate}
                    value={gidNumber}
                    onChange={(e) => setGidNumber(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </div>
              )}
            </div>
            {canUpdate && (
              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={busy}
                  className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700 disabled:opacity-50"
                >
                  {t('app.save')}
                </button>
              </div>
            )}
          </form>

          {/* Members */}
          <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500">
                {t('groups.members')} ({g.member_count}
                {(g.primary_member_count ?? 0) > 0 ? ` + ${g.primary_member_count}` : ''})
              </h2>
              {supportsNestedGroups && (
                <div className="inline-flex rounded-lg border border-slate-200 bg-slate-100 p-0.5 text-xs font-medium">
                  <button
                    type="button"
                    onClick={() => setMembersTab('direct')}
                    className={`rounded-md px-2.5 py-1 transition-colors ${
                      membersTab === 'direct' ? 'bg-white text-slate-900 shadow-2xs' : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {t('groups.directMembersTab')}
                  </button>
                  <button
                    type="button"
                    onClick={() => setMembersTab('effective')}
                    className={`rounded-md px-2.5 py-1 transition-colors ${
                      membersTab === 'effective' ? 'bg-white text-slate-900 shadow-2xs' : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {t('groups.effectiveMembersTab')}
                  </button>
                </div>
              )}
            </div>

            {membersTab === 'direct' ? (
              <>
                {canManage && (
                  <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 space-y-2.5">
                    {supportsNestedGroups && (
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="inline-flex rounded-md border border-slate-200 bg-white p-0.5 text-xs font-medium">
                          <button
                            type="button"
                            onClick={() => setAddKind('users')}
                            className={`rounded px-2.5 py-1 ${
                              addKind === 'users' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:text-slate-900'
                            }`}
                          >
                            {t('groups.addUsersTab')}
                          </button>
                          <button
                            type="button"
                            onClick={() => setAddKind('groups')}
                            className={`rounded px-2.5 py-1 ${
                              addKind === 'groups' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:text-slate-900'
                            }`}
                          >
                            {t('groups.addGroupsTab')}
                          </button>
                        </div>
                        {addKind === 'groups' && canToggleSystemGroups && (
                          <label className="inline-flex items-center gap-1.5 text-xs text-slate-600 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={showSystemChildGroups}
                              onChange={(e) => setShowSystemChildGroups(e.target.checked)}
                              className="accent-indigo-600"
                            />
                            <span>{t('groups.showSystemGroups')}</span>
                          </label>
                        )}
                      </div>
                    )}

                    {addKind === 'users' ? (
                      <>
                        <input
                          type="text"
                          value={userSearch}
                          onChange={(e) => setUserSearch(e.target.value)}
                          placeholder={t('groups.searchUserPlaceholder')}
                          className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm"
                        />
                        {userCandidates.length > 0 && (
                          <div className="flex flex-wrap gap-1.5 max-h-32 overflow-y-auto pt-1">
                            {userCandidates.slice(0, 12).map((u) => (
                              <button
                                key={u.dn}
                                type="button"
                                disabled={busy}
                                onClick={() => run(() => api.addGroupMember(id, u.dn).then(() => undefined), t('groups.addMember'))}
                                className="inline-flex items-center gap-1 rounded-full border border-indigo-200 bg-white px-2.5 py-1 text-xs font-medium text-indigo-700 hover:bg-indigo-50"
                              >
                                <UserPlus className="h-3 w-3" />
                                <span>{u.username}</span>
                              </button>
                            ))}
                          </div>
                        )}
                      </>
                    ) : (
                      <>
                        <input
                          type="text"
                          value={nestedGroupSearch}
                          onChange={(e) => setNestedGroupSearch(e.target.value)}
                          placeholder={t('groups.searchGroupPlaceholder')}
                          className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm"
                        />
                        {groupCandidates.length > 0 && (
                          <div className="flex flex-wrap gap-1.5 max-h-36 overflow-y-auto pt-1">
                            {groupCandidates.slice(0, 16).map((cg) => {
                              const allowed = isADScopeNestingAllowed(g.group_scope, cg.group_scope);
                              return (
                                <button
                                  key={cg.dn}
                                  type="button"
                                  disabled={busy || !allowed}
                                  title={!allowed ? t('groups.nestingIncompatible') : cg.dn}
                                  onClick={() => run(() => api.addGroupMember(id, cg.dn).then(() => undefined), t('groups.addMember'))}
                                  className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-1 text-xs font-medium ${
                                    allowed
                                      ? 'border-indigo-200 bg-white text-indigo-700 hover:bg-indigo-50'
                                      : 'border-slate-200 bg-slate-100 text-slate-400 cursor-not-allowed'
                                  }`}
                                >
                                  <UsersRound className="h-3 w-3" />
                                  <span>{cg.name}</span>
                                  {cg.group_scope && (
                                    <span className="text-[10px] opacity-75">
                                      {' '}({cg.group_scope === 'domain_local' ? 'DL' : cg.group_scope === 'universal' ? 'U' : cg.group_scope === 'builtin_local' ? 'BL' : 'G'})
                                    </span>
                                  )}
                                </button>
                              );
                            })}
                          </div>
                        )}
                      </>
                    )}
                  </div>
                )}

                <div className="divide-y divide-slate-100">
                  {(g.members ?? []).length === 0 ? (
                    <p className="py-4 text-sm text-slate-400">{t('app.noData')}</p>
                  ) : (
                    g.members!.map((m) => (
                      <div key={m.dn || m.username} className="flex items-center justify-between gap-2 py-2.5 text-sm">
                        <div className="min-w-0">{renderMemberIdentity(m)}</div>
                        {canManage && m.id && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => run(() => api.removeGroupMember(id, m.id).then(() => undefined), t('groups.removeMember'))}
                            className="inline-flex shrink-0 items-center gap-1 rounded px-2 py-1 text-xs text-slate-500 hover:bg-rose-50 hover:text-rose-700"
                          >
                            <X className="h-3.5 w-3.5" />
                            {t('groups.removeMember')}
                          </button>
                        )}
                      </div>
                    ))
                  )}
                </div>

                {(g.primary_member_count ?? 0) > 0 && (
                  <div className="border-t border-slate-200 pt-4 space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                        {t('groups.primaryMembersTitle')} ({g.primary_member_count})
                      </h3>
                    </div>
                    <p className="text-xs text-slate-500">{t('groups.primaryMembersHint')}</p>
                    <div className="divide-y divide-slate-100">
                      {(g.primary_members ?? []).map((pm) => (
                        <div key={pm.dn || pm.username} className="flex items-center justify-between gap-2 py-2 text-sm">
                          <div className="min-w-0">{renderMemberIdentity(pm)}</div>
                          <span className="shrink-0 rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-[11px] font-medium text-emerald-700">
                            {t('groups.primaryBadge')}
                          </span>
                        </div>
                      ))}
                    </div>
                    {g.primary_members_truncated && (
                      <p className="text-xs text-amber-700">
                        {t('groups.primaryMembersTruncated', {
                          shown: (g.primary_members ?? []).length,
                          total: g.primary_member_count,
                        })}
                      </p>
                    )}
                  </div>
                )}
              </>
            ) : (
              <div className="space-y-3">
                <p className="text-xs text-slate-500">{t('groups.effectiveMembersHint')}</p>
                {effectiveMembersQ.isLoading ? (
                  <p className="py-6 text-center text-sm text-slate-500">{t('app.loading')}</p>
                ) : effectiveMembersQ.isError ? (
                  <p className="py-4 text-sm text-rose-700 [overflow-wrap:anywhere]">
                    {effectiveMembersQ.error instanceof Error
                      ? effectiveMembersQ.error.message
                      : String(effectiveMembersQ.error)}
                  </p>
                ) : (effectiveMembersQ.data?.items ?? []).length === 0 ? (
                  <p className="py-4 text-sm text-slate-400">{t('app.noData')}</p>
                ) : (
                  <div className="divide-y divide-slate-100">
                    {effectiveMembersQ.data!.items.map((m) => (
                      <div key={m.dn || m.username} className="flex items-center justify-between gap-2 py-2.5 text-sm">
                        <div className="min-w-0">{renderMemberIdentity(m)}</div>
                        <span
                          className={`shrink-0 rounded-full border px-2 py-0.5 text-[11px] font-medium ${
                            m.is_primary
                              ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
                              : m.is_inherited
                                ? 'border-violet-200 bg-violet-50 text-violet-700'
                                : 'border-slate-200 bg-slate-50 text-slate-600'
                          }`}
                        >
                          {m.is_primary
                            ? t('groups.primaryBadge')
                            : m.is_inherited
                              ? t('groups.inheritedBadge')
                              : t('groups.directBadge')}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
                {effectiveMembersQ.data && effectiveMembersQ.data.total > 0 && (
                  <Pagination
                    compact
                    page={effectiveMembersQ.data.page}
                    totalPages={effectiveMembersQ.data.total_pages}
                    total={effectiveMembersQ.data.total}
                    pageSize={effPageSize}
                    onPageChange={setEffPage}
                    onPageSizeChange={(n) => {
                      setEffPageSize(n);
                      setEffPage(1);
                    }}
                  />
                )}
              </div>
            )}
          </section>
        </div>

        {/* Sidebar: Member Of (Parent Groups) + Move to OU */}
        {hasSidebar && (
          <div className="min-w-0 space-y-6">
            {supportsNestedGroups && (
              <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500">
                    {t('groups.memberOf')}
                  </h2>
                </div>

                <div className="flex flex-wrap gap-2">
                  {(g.member_of ?? []).length === 0 ? (
                    <span className="text-sm text-slate-400">{t('groups.noParentGroups')}</span>
                  ) : (
                    g.member_of!.map((pg) => (
                      <span
                        key={pg.dn}
                        className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-slate-50 px-3 py-1 text-xs font-medium text-slate-700"
                      >
                        <Link to={`/groups/${pg.id}`} className="hover:text-indigo-600 hover:underline">
                          {pg.name}
                        </Link>
                        <GroupBadges category={pg.group_category} scope={pg.group_scope} compact />
                        {canManageAnyGroup && pg.can_manage_members !== false && (
                          <button
                            type="button"
                            disabled={busy}
                            aria-label={`${t('groups.removeMember')} ${pg.name}`}
                            onClick={() =>
                              run(() => api.removeGroupMember(pg.id, g.id).then(() => undefined), t('groups.removeMember'))
                            }
                            className="rounded-full p-0.5 text-slate-400 hover:bg-rose-100 hover:text-rose-700"
                          >
                            <X className="h-3 w-3" />
                          </button>
                        )}
                      </span>
                    ))
                  )}
                </div>

                {canManageAnyGroup && !isBuiltinLocal && (
                  <div className="space-y-2 border-t border-slate-100 pt-3">
                    {showParentSystemToggle && (
                      <label className="inline-flex items-center gap-2 text-xs text-slate-600 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={showSystemParentGroups}
                          onChange={(e) => handleToggleParentSystemGroups(e.target.checked)}
                          className="accent-indigo-600"
                        />
                        <span>{t('groups.showSystemGroups')}</span>
                      </label>
                    )}
                    {assignableParentCandidates.length > 0 && (
                      <div className="flex gap-2">
                        <select
                          aria-label={t('groups.selectParentGroup')}
                          value={selectedParentGroupID}
                          onChange={(e) => setSelectedParentGroupID(e.target.value)}
                          className="min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm"
                        >
                          <option value="">{t('groups.selectParentGroup')}</option>
                          {assignableParentCandidates.map((pg) => (
                            <option key={pg.dn} value={pg.id}>
                              {pg.system ? `${pg.name} (${t('groups.systemBadge')})` : pg.name}
                            </option>
                          ))}
                        </select>
                        <button
                          type="button"
                          disabled={!selectedParentGroupID || busy}
                          onClick={() =>
                            run(async () => {
                              await api.addGroupMember(selectedParentGroupID, g.dn);
                              setSelectedParentGroupID('');
                            }, t('groups.addToParentGroup'))
                          }
                          className="inline-flex shrink-0 items-center gap-1 rounded-lg bg-slate-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-40"
                        >
                          <Plus className="h-4 w-4" />
                        </button>
                      </div>
                    )}
                  </div>
                )}
              </section>
            )}

            {canMove && allOUs.length > 0 && (
              <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs space-y-3">
                <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500">{t('groups.moveOU')}</h2>
                <select
                  aria-label={t('groups.moveOU')}
                  value={moveTargetOU}
                  onChange={(e) => setMoveTargetOU(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 font-mono text-xs"
                >
                  {allOUs.map((o) => (
                    <option key={o.dn} value={o.dn}>
                      {o.dn}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  disabled={busy || moveTargetOU === g.ou}
                  onClick={handleMove}
                  className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40"
                >
                  <FolderInput className="h-4 w-4" />
                  {t('groups.moveOU')}
                </button>
              </section>
            )}
          </div>
        )}
      </div>

      <ConfirmDeleteModal
        open={deleteOpen}
        title={t('groups.deleteGroup')}
        prompt={t('groups.confirmDeletePrompt', { name: g.name })}
        expectedName={g.name}
        isSubmitting={busy}
        onClose={() => setDeleteOpen(false)}
        onConfirm={handleDelete}
      />
    </div>
  );
}
