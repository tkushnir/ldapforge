import React, { useState, useEffect } from 'react';
import { useParams, useNavigate, Link } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import {
  ArrowLeft,
  KeyRound,
  Lock,
  Unlock,
  Shield,
  Trash2,
  UserX,
  UserCheck,
  FolderInput,
  Plus,
  X,
  Sparkles,
  CheckCircle2,
  AlertCircle,
  Camera,
} from 'lucide-react';
import { api, APIError, hasCap, fieldAllowed, ObjectScope, OUNode, userAvatarUrl } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { PasswordGeneratorModal } from '../components/PasswordGeneratorModal';
import { ConfirmDeleteModal } from '../components/ConfirmDeleteModal';
import { DnText } from '../components/DnText';
import { GroupBadges } from '../components/GroupBadges';
import { UserAvatar } from '../components/UserAvatar';
import { AvatarUploadModal, CroppedAvatarResult } from '../components/AvatarUploadModal';
import { isValidEmail, resolveLocalizedLabel } from '../utils/fields';
import { isEligiblePrimaryGroup } from '../utils/groups';

function flattenOUs(nodes: OUNode[]): OUNode[] {
  const out: OUNode[] = [];
  const walk = (n: OUNode) => {
    out.push(n);
    n.children?.forEach(walk);
  };
  nodes.forEach(walk);
  return out;
}

export function UserDetailPage() {
  const { id = '' } = useParams();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { t, i18n } = useTranslation();
  const { me } = useAuth();

  const isOperator = me?.policy.ui_mode === 'operator';
  const canManageGroups =
    hasCap(me?.policy, 'users', 'manage_groups') || hasCap(me?.policy, 'groups', 'manage_members');
  const canToggleSystemGroups = !isOperator && canManageGroups;
  const [showSystemGroups, setShowSystemGroups] = useState(false);
  const groupScope: ObjectScope = canToggleSystemGroups && showSystemGroups ? 'all' : 'organization';

  const userQ = useQuery({
    queryKey: ['user', id],
    queryFn: () => api.getUser(id),
    enabled: Boolean(id),
  });

  const assignableGroupsQ = useQuery({
    queryKey: ['groups', 'assignable', groupScope],
    queryFn: () => api.listGroups({ assignable: true, scope: groupScope, page_size: 200 }),
    enabled: canManageGroups,
    placeholderData: (prev) => prev,
  });

  const ouTreeQ = useQuery({
    queryKey: ['ouTree'],
    queryFn: api.ouTree,
    enabled: hasCap(me?.policy, 'users', 'move'),
  });

  // Editable profile fields
  const [cn, setCn] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [givenName, setGivenName] = useState('');
  const [middleName, setMiddleName] = useState('');
  const [sn, setSn] = useState('');
  const [mail, setMail] = useState('');
  const [otherMailbox, setOtherMailbox] = useState('');
  const [telephone, setTelephone] = useState('');
  const [mobile, setMobile] = useState('');
  const [title, setTitle] = useState('');
  const [department, setDepartment] = useState('');
  const [office, setOffice] = useState('');
  const [roomNumber, setRoomNumber] = useState('');
  const [company, setCompany] = useState('');
  const [locality, setLocality] = useState('');
  const [telegram, setTelegram] = useState('');
  const [description, setDescription] = useState('');

  // POSIX fields
  const [uidNumber, setUidNumber] = useState('');
  const [gidNumber, setGidNumber] = useState('');
  const [homeDir, setHomeDir] = useState('');
  const [loginShell, setLoginShell] = useState('');
  const [gecos, setGecos] = useState('');

  // UAC / Password / Move / Group state
  const [newPassword, setNewPassword] = useState('');
  const [mustChangePw, setMustChangePw] = useState(true);
  const [pwModalOpen, setPwModalOpen] = useState(false);
  const [pwNeverExp, setPwNeverExp] = useState(false);
  const [mustChangeFlag, setMustChangeFlag] = useState(false);
  const [expiresDate, setExpiresDate] = useState('');
  const [selectedGroupDN, setSelectedGroupDN] = useState('');
  const [editingPrimaryGroup, setEditingPrimaryGroup] = useState(false);
  const [selectedPrimaryGroupDN, setSelectedPrimaryGroupDN] = useState('');
  const [moveTargetOU, setMoveTargetOU] = useState('');
  const [moveToArchive, setMoveToArchive] = useState(false);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [avatarModalOpen, setAvatarModalOpen] = useState(false);
  const [avatarError, setAvatarError] = useState<string | null>(null);
  const [avatarBusy, setAvatarBusy] = useState(false);

  const [notice, setNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const u = userQ.data;
  useEffect(() => {
    if (!u) return;
    setCn(u.cn || '');
    setDisplayName(u.display_name || '');
    setGivenName(u.given_name || '');
    setMiddleName(u.middle_name || '');
    setSn(u.sn || '');
    setMail(u.mail || '');
    setOtherMailbox(u.other_mailbox || '');
    setTelephone(u.telephone_number || '');
    setMobile(u.mobile || '');
    setTitle(u.title || '');
    setDepartment(u.department || '');
    setOffice(u.physical_delivery_office_name || '');
    setRoomNumber(u.room_number || '');
    setCompany(u.company || '');
    setLocality(u.l || '');
    setTelegram(u.telegram || '');
    setDescription(u.description || '');
    setUidNumber(u.posix?.uid_number != null ? String(u.posix.uid_number) : '');
    setGidNumber(u.posix?.gid_number != null ? String(u.posix.gid_number) : '');
    setHomeDir(u.posix?.home_directory || '');
    setLoginShell(u.posix?.login_shell || '');
    setGecos(u.posix?.gecos || '');
    setPwNeverExp(u.password_never_expires);
    setMustChangeFlag(u.must_change_password);
    setExpiresDate(u.account_expires ? u.account_expires.slice(0, 10) : '');
    setMoveTargetOU(u.ou || '');
    setEditingPrimaryGroup(false);
    setSelectedPrimaryGroupDN('');
  }, [u]);

  useEffect(() => {
    if (groupScope === 'organization' && selectedGroupDN && assignableGroupsQ.data && !assignableGroupsQ.isPlaceholderData) {
      const stillVisible = assignableGroupsQ.data.items.some(
        (g) => g.dn.toLowerCase() === selectedGroupDN.toLowerCase(),
      );
      if (!stillVisible) {
        setSelectedGroupDN('');
      }
    }
  }, [groupScope, selectedGroupDN, assignableGroupsQ.data, assignableGroupsQ.isPlaceholderData]);

  if (!me) return null;
  if (userQ.isLoading) return <div className="py-12 text-center text-slate-500">{t('app.loading')}</div>;
  if (userQ.error || !u) {
    return (
      <div className="rounded-xl border border-rose-200 bg-rose-50 p-6 text-rose-800">
        {(userQ.error as Error)?.message || 'User not found'}
      </div>
    );
  }

  const canUpdate = hasCap(me.policy, 'users', 'update');
  const canResetPw = hasCap(me.policy, 'users', 'reset_password');
  const canUnlock = hasCap(me.policy, 'users', 'unlock');
  const canDisable = hasCap(me.policy, 'users', 'disable');
  const canDelete = hasCap(me.policy, 'users', 'delete') && !u.protected;
  const canMove = hasCap(me.policy, 'users', 'move') && !u.protected;

  const isVisible = (f: string) => fieldAllowed(me.policy.visible_fields, f);
  const isEditable = (f: string) => canUpdate && fieldAllowed(me.policy.editable_fields, f);
  const otherMailboxLabel = resolveLocalizedLabel(
    me.ui?.fields?.other_mailbox?.label,
    i18n.language,
    t('users.otherMailbox'),
  );
  const canEditAvatar =
    Boolean(me.capabilities.supports_avatar) &&
    canUpdate &&
    !u.protected &&
    (isEditable('avatar') || isEditable('thumbnailPhoto') || isEditable('jpegPhoto'));

  const handleUploadAvatar = async (result: CroppedAvatarResult) => {
    setAvatarError(null);
    setAvatarBusy(true);
    try {
      await api.uploadUserAvatar(id, result.blob, result.filename);
      await qc.invalidateQueries({ queryKey: ['user', id] });
      await qc.invalidateQueries({ queryKey: ['users'] });
      await qc.invalidateQueries({ queryKey: ['me'] });
      setAvatarModalOpen(false);
      setNotice({ kind: 'ok', text: t('avatar.updated') });
    } catch (e) {
      setAvatarError(e instanceof APIError ? e.message : String(e));
    } finally {
      URL.revokeObjectURL(result.previewUrl);
      setAvatarBusy(false);
    }
  };

  const handleDeleteAvatar = async () => {
    await runAction(async () => {
      await api.deleteUserAvatar(id);
      await qc.invalidateQueries({ queryKey: ['me'] });
    }, t('avatar.deleted'));
  };

  const handleRemoveAvatarFromModal = async () => {
    setAvatarError(null);
    setAvatarBusy(true);
    try {
      await api.deleteUserAvatar(id);
      await qc.invalidateQueries({ queryKey: ['user', id] });
      await qc.invalidateQueries({ queryKey: ['users'] });
      await qc.invalidateQueries({ queryKey: ['me'] });
      setAvatarModalOpen(false);
      setNotice({ kind: 'ok', text: t('avatar.deleted') });
    } catch (e) {
      setAvatarError(e instanceof APIError ? e.message : String(e));
    } finally {
      setAvatarBusy(false);
    }
  };

  const runAction = async (fn: () => Promise<void>, successText: string) => {
    setNotice(null);
    setBusy(true);
    try {
      await fn();
      await qc.invalidateQueries({ queryKey: ['user', id] });
      await qc.invalidateQueries({ queryKey: ['users'] });
      setNotice({ kind: 'ok', text: successText });
    } catch (e) {
      setNotice({ kind: 'err', text: e instanceof APIError ? e.message : String(e) });
    } finally {
      setBusy(false);
    }
  };

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    const payload: Record<string, unknown> = {};
    if ((isEditable('cn') || isEditable('name')) && !u.protected && cn.trim()) {
      payload.cn = cn.trim();
    }
    if (isEditable('displayName')) payload.display_name = displayName;
    if (isEditable('givenName')) payload.given_name = givenName;
    if (me.capabilities.supports_middle_name && isEditable('middleName')) payload.middle_name = middleName;
    if (isEditable('sn')) payload.sn = sn;
    if (isEditable('mail')) payload.mail = mail;
    if (me.capabilities.supports_other_mailbox && isEditable('otherMailbox')) {
      const trimmedOtherMailbox = otherMailbox.trim();
      if (trimmedOtherMailbox && !isValidEmail(trimmedOtherMailbox)) {
        setNotice({ kind: 'err', text: t('users.invalidEmail', { field: otherMailboxLabel }) });
        return;
      }
      payload.other_mailbox = trimmedOtherMailbox;
    }
    if (isEditable('telephoneNumber')) payload.telephone_number = telephone;
    if (isEditable('mobile')) payload.mobile = mobile;
    if (isEditable('title')) payload.title = title;
    if (isEditable('department')) payload.department = department;
    if (isEditable('physicalDeliveryOfficeName') || isEditable('office')) {
      payload.physical_delivery_office_name = office;
    }
    if (me.capabilities.supports_room_number && isEditable('roomNumber')) {
      payload.room_number = roomNumber;
    }
    if (isEditable('company')) payload.company = company;
    if (isEditable('l') || isEditable('locality')) payload.l = locality;
    if (me.capabilities.supports_telegram && isEditable('telegram')) payload.telegram = telegram;
    if (isEditable('description')) payload.description = description;
    const canEditPOSIX = isEditable('posix') || isEditable('uidNumber');
    const canEditGecos = canEditPOSIX || isEditable('gecos');
    const supportsStandaloneGecos = me.capabilities.driver_name === 'samba-ad' || Boolean(u.posix?.gecos);
    if (me.capabilities.posix_enabled && canEditGecos) {
      const trimmedGecos = gecos.trim();
      const hadGecos = Boolean(u.posix?.gecos);
      if (canEditPOSIX) {
        payload.posix = {
          uid_number: uidNumber ? Number(uidNumber) : null,
          gid_number: gidNumber ? Number(gidNumber) : null,
          home_directory: homeDir,
          login_shell: loginShell,
          ...(trimmedGecos ? { gecos: trimmedGecos } : hadGecos ? { clear_gecos: true } : {}),
        };
      } else if (trimmedGecos || hadGecos) {
        payload.posix = trimmedGecos ? { gecos: trimmedGecos } : { clear_gecos: true };
      }
    } else if (!me.capabilities.posix_enabled && supportsStandaloneGecos && canEditGecos) {
      const trimmedGecos = gecos.trim();
      const hadGecos = Boolean(u.posix?.gecos);
      if (trimmedGecos || hadGecos) {
        payload.posix = trimmedGecos ? { gecos: trimmedGecos } : { clear_gecos: true };
      }
    }
    setNotice(null);
    setBusy(true);
    try {
      const updated = await api.updateUser(id, payload);
      await qc.invalidateQueries({ queryKey: ['users'] });
      if (updated.id && updated.id !== id) {
        qc.setQueryData(['user', updated.id], updated);
        navigate(`/users/${updated.id}`, { replace: true });
      } else {
        await qc.invalidateQueries({ queryKey: ['user', id] });
      }
      setNotice({ kind: 'ok', text: t('users.saved') });
    } catch (err) {
      setNotice({ kind: 'err', text: err instanceof APIError ? err.message : String(err) });
    } finally {
      setBusy(false);
    }
  };

  const handleResetPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newPassword) return;
    await runAction(async () => {
      await api.resetPassword(id, newPassword, mustChangePw);
      setNewPassword('');
    }, t('users.passwordUpdated'));
  };

  const handleSaveUAC = async () => {
    await runAction(async () => {
      await api.updateUAC(id, {
        password_never_expires: pwNeverExp,
        must_change_password: mustChangeFlag,
        ...(expiresDate
          ? { account_expires: new Date(expiresDate + 'T23:59:59Z').toISOString() }
          : { clear_account_expires: true }),
      });
    }, t('users.saved'));
  };

  const handleMove = async () => {
    if (!moveTargetOU || moveTargetOU === u.ou) return;
    setNotice(null);
    setBusy(true);
    try {
      const moved = await api.moveUser(id, moveTargetOU);
      await qc.invalidateQueries({ queryKey: ['users'] });
      navigate(`/users/${moved.id}`, { replace: true });
    } catch (e) {
      setNotice({ kind: 'err', text: e instanceof APIError ? e.message : String(e) });
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (typed: string) => {
    setBusy(true);
    try {
      await api.deleteUser(id, typed);
      await qc.invalidateQueries({ queryKey: ['users'] });
      navigate('/users', { replace: true });
    } catch (e) {
      setNotice({ kind: 'err', text: e instanceof APIError ? e.message : String(e) });
      setDeleteOpen(false);
    } finally {
      setBusy(false);
    }
  };

  const allOUs = ouTreeQ.data ? flattenOUs(ouTreeQ.data.tree) : [];
  const memberGroupDNs = new Set((u.groups ?? []).map((g) => g.dn.toLowerCase()));
  if (u.primary_group?.dn) {
    memberGroupDNs.add(u.primary_group.dn.toLowerCase());
  }
  const availableGroups = (assignableGroupsQ.data?.items ?? [])
    .filter((g) => (groupScope === 'all' || !g.system) && !memberGroupDNs.has(g.dn.toLowerCase()))
    .sort((a, b) => Number(Boolean(a.system)) - Number(Boolean(b.system)));
  const hasAssignableSystemGroups = Boolean(assignableGroupsQ.data?.has_assignable_system_groups);
  const showSystemGroupsToggle = canToggleSystemGroups && (showSystemGroups || hasAssignableSystemGroups);

  // Eligible primary group targets: Global or Universal Security groups from current manageable groups + assignable groups.
  const primaryGroupCandidates = (() => {
    if (!me.capabilities.supports_primary_group || !canManageGroups || u.protected) return [];
    const currentPrimaryDN = u.primary_group?.dn.toLowerCase() ?? '';
    const byDN = new Map<string, { dn: string; name: string; system?: boolean }>();
    for (const g of u.groups ?? []) {
      const key = g.dn.toLowerCase();
      if (key === currentPrimaryDN || g.can_manage_members === false) continue;
      if (isEligiblePrimaryGroup(g)) {
        byDN.set(key, { dn: g.dn, name: g.name });
      }
    }
    for (const g of assignableGroupsQ.data?.items ?? []) {
      if (groupScope !== 'all' && g.system) continue;
      const key = g.dn.toLowerCase();
      if (key === currentPrimaryDN || !isEligiblePrimaryGroup(g)) continue;
      byDN.set(key, { dn: g.dn, name: g.name, system: g.system });
    }
    return Array.from(byDN.values()).sort((a, b) => {
      const sysDiff = Number(Boolean(a.system)) - Number(Boolean(b.system));
      if (sysDiff !== 0) return sysDiff;
      return a.name.localeCompare(b.name);
    });
  })();

  const handleToggleSystemGroups = (checked: boolean) => {
    setShowSystemGroups(checked);
    if (!checked && selectedGroupDN) {
      const picked = (assignableGroupsQ.data?.items ?? []).find(
        (g) => g.dn.toLowerCase() === selectedGroupDN.toLowerCase(),
      );
      if (!picked || picked.system) {
        setSelectedGroupDN('');
      }
    }
  };

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex min-w-0 items-start gap-3">
          <Link to="/users" className="mt-1 shrink-0 rounded-lg border border-slate-200 bg-white p-2 text-slate-600 hover:bg-slate-50">
            <ArrowLeft className="h-4 w-4" />
          </Link>
          <div className="relative shrink-0">
            <UserAvatar
              name={u.display_name}
              username={u.username}
              src={u.has_avatar ? userAvatarUrl(u.id, u.avatar_etag) : null}
              size="lg"
            />
            {canEditAvatar && (
              <button
                type="button"
                onClick={() => {
                  setAvatarError(null);
                  setAvatarModalOpen(true);
                }}
                title={u.has_avatar ? t('avatar.changeBtn') : t('avatar.uploadBtn')}
                aria-label={u.has_avatar ? t('avatar.changeBtn') : t('avatar.uploadBtn')}
                className="absolute -bottom-1 -right-1 flex h-7 w-7 items-center justify-center rounded-full border border-slate-200 bg-white text-slate-700 shadow-xs hover:border-indigo-300 hover:bg-indigo-50 hover:text-indigo-700"
              >
                <Camera className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-2xl font-bold text-slate-900">{u.display_name || u.username}</h1>
              <span className="rounded bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-700">{u.username}</span>
              <span
                className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${
                  u.enabled ? 'bg-emerald-50 text-emerald-700 border border-emerald-200' : 'bg-slate-200 text-slate-700'
                }`}
              >
                {u.enabled ? t('users.enabled') : t('users.disabled')}
              </span>
              {u.locked && (
                <span className="inline-flex items-center gap-1 rounded-full bg-rose-50 px-2.5 py-0.5 text-xs font-medium text-rose-700 border border-rose-200">
                  <Lock className="h-3 w-3" /> {t('users.locked')}
                </span>
              )}
              {u.protected && (
                <span className="inline-flex items-center gap-1 rounded-full bg-amber-50 px-2.5 py-0.5 text-xs font-medium text-amber-800 border border-amber-200">
                  <Shield className="h-3 w-3" /> {t('users.protected')}
                </span>
              )}
            </div>
            <p className="mt-1 font-mono text-xs text-slate-500">
              <DnText dn={u.dn} />
            </p>
            {u.object_sid && <p className="font-mono text-[11px] text-slate-400">SID: {u.object_sid}</p>}
            {canEditAvatar && (
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => {
                    setAvatarError(null);
                    setAvatarModalOpen(true);
                  }}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  <Camera className="h-3.5 w-3.5" />
                  <span>{u.has_avatar ? t('avatar.changeBtn') : t('avatar.uploadBtn')}</span>
                </button>
                {u.has_avatar && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={handleDeleteAvatar}
                    className="inline-flex items-center gap-1 rounded-md border border-rose-200 bg-white px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    <span>{t('avatar.removeBtn')}</span>
                  </button>
                )}
              </div>
            )}
          </div>
        </div>

        {u.locked && canUnlock && (
          <button
            type="button"
            disabled={busy}
            onClick={() => runAction(() => api.unlockUser(id).then(() => undefined), t('users.unlocked'))}
            className="inline-flex items-center gap-2 rounded-lg bg-amber-500 px-4 py-2 text-sm font-semibold text-white hover:bg-amber-600"
          >
            <Unlock className="h-4 w-4" />
            {t('users.unlock')}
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

      <div className="grid gap-6 lg:grid-cols-3">
        {/* Left 2 columns: Profile + POSIX + Groups */}
        <div className="min-w-0 space-y-6 lg:col-span-2">
          <form onSubmit={handleSaveProfile} className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs space-y-4">
            <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500">{t('users.profileSection')}</h2>
            <div className="grid gap-4 sm:grid-cols-2">
              {(isVisible('cn') || isVisible('name')) && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.cn')}</label>
                  <input
                    type="text"
                    required
                    disabled={(!isEditable('cn') && !isEditable('name')) || u.protected}
                    value={cn}
                    onChange={(e) => setCn(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </div>
              )}
              {isVisible('displayName') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.displayName')}</label>
                  <input
                    type="text"
                    disabled={!isEditable('displayName')}
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </div>
              )}
              {isVisible('mail') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.mail')}</label>
                  <input
                    type="email"
                    disabled={!isEditable('mail')}
                    value={mail}
                    onChange={(e) => setMail(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </div>
              )}
              {(me.capabilities.supports_other_mailbox || Boolean(u.other_mailbox)) && isVisible('otherMailbox') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{otherMailboxLabel}</label>
                  <input
                    type="email"
                    disabled={!me.capabilities.supports_other_mailbox || !isEditable('otherMailbox')}
                    value={otherMailbox}
                    onChange={(e) => setOtherMailbox(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </div>
              )}
              {isVisible('givenName') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.givenName')}</label>
                  <input
                    type="text"
                    disabled={!isEditable('givenName')}
                    value={givenName}
                    onChange={(e) => setGivenName(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </div>
              )}
              {(me.capabilities.supports_middle_name || Boolean(u.middle_name)) && isVisible('middleName') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.middleName')}</label>
                  <input
                    type="text"
                    disabled={!me.capabilities.supports_middle_name || !isEditable('middleName')}
                    value={middleName}
                    onChange={(e) => setMiddleName(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </div>
              )}
              {isVisible('sn') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.sn')}</label>
                  <input
                    type="text"
                    disabled={!isEditable('sn')}
                    value={sn}
                    onChange={(e) => setSn(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </div>
              )}
              {isVisible('telephoneNumber') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.telephone')}</label>
                  <input
                    type="text"
                    disabled={!isEditable('telephoneNumber')}
                    value={telephone}
                    onChange={(e) => setTelephone(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </div>
              )}
              {isVisible('mobile') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.mobile')}</label>
                  <input
                    type="text"
                    disabled={!isEditable('mobile')}
                    value={mobile}
                    onChange={(e) => setMobile(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </div>
              )}
              {isVisible('title') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.titleField')}</label>
                  <input
                    type="text"
                    disabled={!isEditable('title')}
                    value={title}
                    onChange={(e) => setTitle(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </div>
              )}
              {isVisible('department') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.department')}</label>
                  <input
                    type="text"
                    disabled={!isEditable('department')}
                    value={department}
                    onChange={(e) => setDepartment(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </div>
              )}
              {(isVisible('physicalDeliveryOfficeName') || isVisible('office')) && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.office')}</label>
                  <input
                    type="text"
                    disabled={!isEditable('physicalDeliveryOfficeName') && !isEditable('office')}
                    value={office}
                    onChange={(e) => setOffice(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </div>
              )}
              {(me.capabilities.supports_room_number || Boolean(u.room_number)) && isVisible('roomNumber') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.roomNumber')}</label>
                  <input
                    type="text"
                    disabled={!me.capabilities.supports_room_number || !isEditable('roomNumber')}
                    value={roomNumber}
                    onChange={(e) => setRoomNumber(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </div>
              )}
              {isVisible('company') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.company')}</label>
                  <input
                    type="text"
                    disabled={!isEditable('company')}
                    value={company}
                    onChange={(e) => setCompany(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </div>
              )}
              {(isVisible('l') || isVisible('locality')) && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.locality')}</label>
                  <input
                    type="text"
                    disabled={!isEditable('l') && !isEditable('locality')}
                    value={locality}
                    onChange={(e) => setLocality(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </div>
              )}
              {me.capabilities.supports_telegram && isVisible('telegram') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.telegram')}</label>
                  <input
                    type="text"
                    placeholder="@username"
                    disabled={!isEditable('telegram')}
                    value={telegram}
                    onChange={(e) => setTelegram(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </div>
              )}
              {isVisible('description') && (
                <div className="sm:col-span-2">
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.description')}</label>
                  <input
                    type="text"
                    disabled={!isEditable('description')}
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </div>
              )}
            </div>

            {me.capabilities.posix_enabled && (isVisible('posix') || isVisible('uidNumber') || isVisible('gecos')) && (
              <div className="border-t border-slate-100 pt-4 space-y-3">
                <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">{t('users.posixSection')}</h3>
                <div className="grid gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.uidNumber')}</label>
                    <div className="flex gap-1.5">
                      <input
                        type="number"
                        disabled={!isEditable('posix') && !isEditable('uidNumber')}
                        value={uidNumber}
                        onChange={(e) => setUidNumber(e.target.value)}
                        className="w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-sm disabled:bg-slate-50"
                      />
                      {(isEditable('posix') || isEditable('uidNumber')) && (
                        <button
                          type="button"
                          onClick={async () => {
                            try {
                              const r = await api.nextPOSIXID('uid');
                              const nextStr = String(r.id);
                              if (me.directory.posix.user_private_group && (!gidNumber || gidNumber === uidNumber)) {
                                setGidNumber(nextStr);
                              }
                              setUidNumber(nextStr);
                            } catch (e) {
                              setNotice({ kind: 'err', text: String(e) });
                            }
                          }}
                          title={t('users.autoAllocate')}
                          className="rounded-lg border border-slate-300 px-2 hover:bg-slate-50"
                        >
                          <Sparkles className="h-4 w-4 text-slate-600" />
                        </button>
                      )}
                    </div>
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.gidNumber')}</label>
                    <div className="flex gap-1.5">
                      <input
                        type="number"
                        disabled={!isEditable('posix') && !isEditable('uidNumber')}
                        value={gidNumber}
                        onChange={(e) => setGidNumber(e.target.value)}
                        className="w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-sm disabled:bg-slate-50"
                      />
                      {(isEditable('posix') || isEditable('uidNumber')) && (
                        <button
                          type="button"
                          disabled={!uidNumber}
                          onClick={() => setGidNumber(uidNumber)}
                          title={t('users.setGidToUidTitle')}
                          className="shrink-0 rounded-lg border border-slate-300 px-2 font-mono text-xs text-slate-600 hover:bg-slate-50 disabled:opacity-40"
                        >
                          {t('users.setGidToUid')}
                        </button>
                      )}
                    </div>
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.homeDirectory')}</label>
                    <input
                      type="text"
                      disabled={!isEditable('posix') && !isEditable('uidNumber')}
                      value={homeDir}
                      onChange={(e) => setHomeDir(e.target.value)}
                      className="w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-sm disabled:bg-slate-50"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.loginShell')}</label>
                    <input
                      type="text"
                      disabled={!isEditable('posix') && !isEditable('uidNumber')}
                      placeholder={me.directory.posix.default_shell || '/bin/bash'}
                      value={loginShell}
                      onChange={(e) => setLoginShell(e.target.value)}
                      className="w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-sm disabled:bg-slate-50"
                    />
                  </div>
                  <div className="sm:col-span-2">
                    <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.gecos')}</label>
                    <input
                      type="text"
                      disabled={!isEditable('posix') && !isEditable('uidNumber') && !isEditable('gecos')}
                      value={gecos}
                      onChange={(e) => setGecos(e.target.value)}
                      placeholder={t('users.gecosPlaceholder')}
                      className="w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-sm disabled:bg-slate-50"
                    />
                    <p className="mt-1 text-[11px] text-slate-500">{t('users.gecosHint')}</p>
                  </div>
                </div>
              </div>
            )}

            {!me.capabilities.posix_enabled &&
              (me.capabilities.driver_name === 'samba-ad' || Boolean(u.posix?.gecos)) &&
              (isVisible('gecos') || isVisible('posix')) && (
                <div className="border-t border-slate-100 pt-4">
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.gecos')}</label>
                  <input
                    type="text"
                    disabled={!isEditable('posix') && !isEditable('uidNumber') && !isEditable('gecos')}
                    value={gecos}
                    onChange={(e) => setGecos(e.target.value)}
                    placeholder={t('users.gecosPlaceholder')}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm disabled:bg-slate-50 disabled:text-slate-500"
                  />
                  <p className="mt-1 text-[11px] text-slate-500">{t('users.gecosHint')}</p>
                </div>
              )}

            {canUpdate && (
              <div className="flex justify-end pt-2">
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

          {/* Group Memberships */}
          <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500">{t('users.groups')}</h2>
              {showSystemGroupsToggle && (
                <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-600 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={showSystemGroups}
                    onChange={(e) => handleToggleSystemGroups(e.target.checked)}
                    className="accent-indigo-600"
                  />
                  <span>{t('users.showSystemGroups')}</span>
                </label>
              )}
            </div>

            {me.capabilities.supports_primary_group && (u.primary_group || u.primary_group_id) && (
              <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-semibold text-slate-600">{t('users.primaryGroup')}:</span>
                    <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 text-xs font-medium text-emerald-800">
                      {u.primary_group ? (
                        <Link to={`/groups/${u.primary_group.id}`} className="hover:underline">
                          {u.primary_group.name}
                        </Link>
                      ) : (
                        <span className="font-mono">RID {u.primary_group_id}</span>
                      )}
                      <span className="rounded bg-emerald-600/15 px-1.5 py-0.2 text-[10px] font-semibold text-emerald-900">
                        {t('users.primaryBadge')}
                      </span>
                    </span>
                    {u.primary_group && (
                      <GroupBadges
                        category={u.primary_group.group_category}
                        scope={u.primary_group.group_scope}
                        compact
                      />
                    )}
                  </div>
                  {canManageGroups && !u.protected && !editingPrimaryGroup && primaryGroupCandidates.length > 0 && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => {
                        setSelectedPrimaryGroupDN('');
                        setEditingPrimaryGroup(true);
                      }}
                      className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                    >
                      {t('users.changePrimaryGroup')}
                    </button>
                  )}
                </div>

                {editingPrimaryGroup && (
                  <div className="space-y-2 border-t border-slate-200 pt-2.5">
                    <div className="flex flex-wrap gap-2">
                      <select
                        aria-label={t('users.selectPrimaryGroup')}
                        value={selectedPrimaryGroupDN}
                        onChange={(e) => setSelectedPrimaryGroupDN(e.target.value)}
                        className="min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm"
                      >
                        <option value="">{t('users.selectPrimaryGroup')}</option>
                        {primaryGroupCandidates.map((pg) => (
                          <option key={pg.dn} value={pg.dn}>
                            {pg.system ? `${pg.name} (${t('groups.systemBadge')})` : pg.name}
                          </option>
                        ))}
                      </select>
                      <button
                        type="button"
                        disabled={!selectedPrimaryGroupDN || busy}
                        onClick={() =>
                          runAction(async () => {
                            await api.setUserPrimaryGroup(id, selectedPrimaryGroupDN);
                            await qc.invalidateQueries({ queryKey: ['groups'] });
                            setEditingPrimaryGroup(false);
                            setSelectedPrimaryGroupDN('');
                          }, t('users.primaryGroupUpdated'))
                        }
                        className="rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-700 disabled:opacity-40"
                      >
                        {t('users.applyPrimaryGroup')}
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setEditingPrimaryGroup(false);
                          setSelectedPrimaryGroupDN('');
                        }}
                        className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-50"
                      >
                        {t('app.cancel')}
                      </button>
                    </div>
                    <p className="text-[11px] text-slate-500">{t('users.primaryGroupHint')}</p>
                  </div>
                )}
              </div>
            )}

            <div className="flex flex-wrap gap-2">
              {(u.groups ?? []).length === 0 ? (
                <span className="text-sm text-slate-400">{t('app.noData')}</span>
              ) : (
                u.groups!.map((g) => (
                  <span
                    key={g.dn}
                    className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-slate-50 px-3 py-1 text-xs font-medium text-slate-700"
                  >
                    <Link to={`/groups/${g.id}`} className="hover:text-indigo-600 hover:underline">
                      {g.name}
                    </Link>
                    {g.group_category === 'distribution' && (
                      <GroupBadges category={g.group_category} compact />
                    )}
                    {canManageGroups && g.can_manage_members !== false && (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => runAction(() => api.removeUserGroup(id, g.id).then(() => undefined), t('users.saved'))}
                        className="rounded-full p-0.5 text-slate-400 hover:bg-rose-100 hover:text-rose-700"
                      >
                        <X className="h-3 w-3" />
                      </button>
                    )}
                  </span>
                ))
              )}
            </div>

            {canManageGroups && availableGroups.length > 0 && (
              <div className="flex gap-2 pt-2">
                <select
                  value={selectedGroupDN}
                  onChange={(e) => setSelectedGroupDN(e.target.value)}
                  className="flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm"
                >
                  <option value="">{t('users.selectGroup')}</option>
                  {availableGroups.map((g) => (
                    <option key={g.dn} value={g.dn}>
                      {g.system ? `${g.name} (${t('groups.systemBadge')})` : g.name}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  disabled={!selectedGroupDN || busy}
                  onClick={() =>
                    runAction(async () => {
                      await api.addUserGroup(id, selectedGroupDN);
                      setSelectedGroupDN('');
                    }, t('users.saved'))
                  }
                  className="inline-flex items-center gap-1 rounded-lg bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-40"
                >
                  <Plus className="h-4 w-4" />
                  {t('users.addGroup')}
                </button>
              </div>
            )}
          </section>
        </div>

        {/* Right column: Password Reset, UAC Controls, Move OU, Danger Zone */}
        <div className="min-w-0 space-y-6">
          {canResetPw && (
            <form onSubmit={handleResetPassword} className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs space-y-3">
              <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500">{t('users.resetPassword')}</h2>
              <div className="flex gap-1.5">
                <input
                  type="text"
                  required
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="New password"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm"
                />
                <button
                  type="button"
                  onClick={() => setPwModalOpen(true)}
                  title={t('users.generatePassword')}
                  className="rounded-lg border border-indigo-200 bg-indigo-50 px-2.5 text-indigo-700 hover:bg-indigo-100"
                >
                  <KeyRound className="h-4 w-4" />
                </button>
              </div>
              {me.capabilities.supports_must_change_password && (
                <label className="flex items-center gap-2 text-xs text-slate-700">
                  <input type="checkbox" checked={mustChangePw} onChange={(e) => setMustChangePw(e.target.checked)} className="accent-indigo-600" />
                  <span>{t('users.mustChangePassword')}</span>
                </label>
              )}
              <button
                type="submit"
                disabled={busy || !newPassword}
                className="w-full rounded-lg bg-indigo-600 px-3 py-2 text-sm font-medium text-white hover:bg-indigo-700 disabled:opacity-50"
              >
                {t('users.resetPassword')}
              </button>
            </form>
          )}

          {me.capabilities.supports_uac && canUpdate && (
            <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs space-y-3">
              <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500">{t('users.accountControls')}</h2>
              <label className="flex items-center gap-2 text-sm text-slate-700">
                <input type="checkbox" checked={pwNeverExp} onChange={(e) => setPwNeverExp(e.target.checked)} className="accent-indigo-600" />
                <span>{t('users.passwordNeverExpires')}</span>
              </label>
              <label className="flex items-center gap-2 text-sm text-slate-700">
                <input type="checkbox" checked={mustChangeFlag} onChange={(e) => setMustChangeFlag(e.target.checked)} className="accent-indigo-600" />
                <span>{t('users.mustChangePassword')}</span>
              </label>
              {me.capabilities.supports_account_expires && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.accountExpires')}</label>
                  <div className="flex gap-1.5">
                    <input
                      type="date"
                      value={expiresDate}
                      onChange={(e) => setExpiresDate(e.target.value)}
                      className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-sm"
                    />
                    {expiresDate && (
                      <button
                        type="button"
                        onClick={() => setExpiresDate('')}
                        className="rounded-lg border border-slate-300 px-2 text-xs text-slate-600 hover:bg-slate-50"
                      >
                        ×
                      </button>
                    )}
                  </div>
                </div>
              )}
              <button
                type="button"
                disabled={busy}
                onClick={handleSaveUAC}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50"
              >
                {t('app.save')}
              </button>
            </section>
          )}

          {canMove && allOUs.length > 0 && (
            <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs space-y-3">
              <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500">{t('users.moveOU')}</h2>
              <select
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
                disabled={busy || moveTargetOU === u.ou}
                onClick={handleMove}
                className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40"
              >
                <FolderInput className="h-4 w-4" />
                {t('users.moveOU')}
              </button>
            </section>
          )}

          {(canDisable || canDelete) && !u.protected && (
            <section className="min-w-0 rounded-xl border border-rose-200 bg-rose-50/40 p-5 space-y-3">
              <h2 className="text-sm font-semibold uppercase tracking-wide text-rose-700">{t('users.dangerZone')}</h2>
              {canDisable && (
                <>
                  {u.enabled ? (
                    <div className="space-y-2">
                      {me.directory.archive_ou && (
                        <label className="flex items-start gap-2 text-xs text-slate-700 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={moveToArchive}
                            onChange={(e) => setMoveToArchive(e.target.checked)}
                            className="mt-0.5 shrink-0 accent-amber-600"
                          />
                          <span className="min-w-0 flex-1 leading-relaxed">
                            <span className="block">{t('users.moveToArchive')}</span>
                            <DnText
                              dn={me.directory.archive_ou}
                              className="mt-0.5 block font-mono text-[11px] text-slate-500"
                            />
                          </span>
                        </label>
                      )}
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() =>
                          runAction(() => api.disableUser(id, moveToArchive).then(() => undefined), t('users.disabledOk'))
                        }
                        className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-sm font-medium text-amber-900 hover:bg-amber-100"
                      >
                        <UserX className="h-4 w-4" />
                        {t('users.disableAccount')}
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() =>
                        runAction(() => api.updateUAC(id, { enabled: true }).then(() => undefined), t('users.saved'))
                      }
                      className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-2 text-sm font-medium text-emerald-900 hover:bg-emerald-100"
                    >
                      <UserCheck className="h-4 w-4" />
                      {t('users.enableAccount')}
                    </button>
                  )}
                </>
              )}

              {canDelete && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => setDeleteOpen(true)}
                  className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-rose-600 px-3 py-2 text-sm font-medium text-white hover:bg-rose-700"
                >
                  <Trash2 className="h-4 w-4" />
                  {t('users.hardDelete')}
                </button>
              )}
            </section>
          )}
        </div>
      </div>

      <PasswordGeneratorModal
        open={pwModalOpen}
        minLength={me.directory.password_min_length}
        onClose={() => setPwModalOpen(false)}
        onApply={(pw) => setNewPassword(pw)}
      />

      <ConfirmDeleteModal
        open={deleteOpen}
        title={t('users.hardDelete')}
        warning={t('users.hardDeleteWarning')}
        prompt={t('users.confirmDeletePrompt', { name: u.username })}
        expectedName={u.username}
        isSubmitting={busy}
        onClose={() => setDeleteOpen(false)}
        onConfirm={handleDelete}
      />

      <AvatarUploadModal
        open={avatarModalOpen}
        initialImageUrl={u.has_avatar ? userAvatarUrl(u.id, u.avatar_etag) : null}
        maxSizePx={me.directory.avatar?.max_size_px ?? 290}
        maxBytes={me.directory.avatar?.max_bytes ?? 102400}
        busy={avatarBusy}
        error={avatarError}
        onClose={() => {
          setAvatarError(null);
          setAvatarModalOpen(false);
        }}
        onConfirm={handleUploadAvatar}
        onRemove={u.has_avatar ? handleRemoveAvatarFromModal : undefined}
      />
    </div>
  );
}
