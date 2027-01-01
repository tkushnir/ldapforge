import React, { useState, useEffect } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { ArrowLeft, KeyRound, Sparkles, CheckCircle2, AlertCircle, Camera, Trash2 } from 'lucide-react';
import { api, APIError, fieldAllowed, hasCap, OUNode } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { PasswordGeneratorModal } from '../components/PasswordGeneratorModal';
import { UserAvatar } from '../components/UserAvatar';
import { AvatarUploadModal, CroppedAvatarResult } from '../components/AvatarUploadModal';
import { isValidEmail, resolveLocalizedLabel } from '../utils/fields';

function flattenOUs(nodes: OUNode[]): OUNode[] {
  const out: OUNode[] = [];
  const walk = (n: OUNode) => {
    out.push(n);
    n.children?.forEach(walk);
  };
  nodes.forEach(walk);
  return out;
}

export function CreateUserPage() {
  const { t, i18n } = useTranslation();
  const { me } = useAuth();
  const navigate = useNavigate();
  const qc = useQueryClient();

  const isOperator = me?.policy.ui_mode === 'operator';
  const defaultOU = me?.policy.default_user_ou || me?.directory.user_base_dn || '';

  const [username, setUsername] = useState('');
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
  const [company, setCompany] = useState('');
  const [locality, setLocality] = useState('');
  const [telegram, setTelegram] = useState('');
  const [description, setDescription] = useState('');
  const [targetOU, setTargetOU] = useState(defaultOU);
  const [password, setPassword] = useState('');
  const [mustChange, setMustChange] = useState(true);
  const [neverExpires, setNeverExpires] = useState(false);
  const [enabled, setEnabled] = useState(true);
  const [selectedGroups, setSelectedGroups] = useState<string[]>([]);

  // POSIX state
  const [autoPOSIX, setAutoPOSIX] = useState(me?.directory.posix.auto_allocate ?? true);
  const [userPrivateGroup, setUserPrivateGroup] = useState(me?.directory.posix.user_private_group ?? false);
  const [uidNumber, setUidNumber] = useState('');
  const [gidNumber, setGidNumber] = useState('');
  const [homeDir, setHomeDir] = useState('');
  const [loginShell, setLoginShell] = useState(me?.directory.posix.default_shell ?? '/bin/bash');
  const [gecos, setGecos] = useState('');
  const [uidCheck, setUidCheck] = useState<'idle' | 'unique' | 'taken' | 'taken_group'>('idle');

  const [pwModalOpen, setPwModalOpen] = useState(false);
  const [avatarModalOpen, setAvatarModalOpen] = useState(false);
  const [pendingAvatar, setPendingAvatar] = useState<CroppedAvatarResult | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    return () => {
      if (pendingAvatar) URL.revokeObjectURL(pendingAvatar.previewUrl);
    };
  }, [pendingAvatar]);

  const ouTreeQ = useQuery({
    queryKey: ['ouTree'],
    queryFn: api.ouTree,
    enabled: !isOperator,
  });
  const assignableGroupsQ = useQuery({
    queryKey: ['groups', 'assignable'],
    queryFn: () => api.listGroups({ assignable: true, page_size: 200 }),
  });

  if (!me) return null;

  const canEdit = (field: string) => fieldAllowed(me.policy.editable_fields, field);
  const canSetAvatar =
    Boolean(me.capabilities.supports_avatar) &&
    hasCap(me.policy, 'users', 'update') &&
    (canEdit('avatar') || canEdit('thumbnailPhoto') || canEdit('jpegPhoto'));
  const isReq = (field: string) => me.policy.required_fields?.some((f) => f.toLowerCase() === field.toLowerCase());
  const otherMailboxLabel = resolveLocalizedLabel(
    me.ui?.fields?.other_mailbox?.label,
    i18n.language,
    t('users.otherMailbox'),
  );
  const defaultCNMode = me.directory.default_cn === 'username' ? 'username' : 'display_name';
  const autoCNPreview =
    defaultCNMode === 'username'
      ? username.trim()
      : displayName.trim() || `${givenName} ${sn}`.trim() || username.trim();
  const cnPlaceholder = autoCNPreview
    ? t('users.cnAutoPreview', { value: autoCNPreview })
    : defaultCNMode === 'username'
      ? t('users.cnPlaceholderUsername')
      : t('users.cnPlaceholder');
  const allOUs = ouTreeQ.data ? flattenOUs(ouTreeQ.data.tree) : [];

  const handleAllocUID = async () => {
    try {
      const res = await api.nextPOSIXID('uid');
      setUidNumber(String(res.id));
      setAutoPOSIX(false);
      if (userPrivateGroup) {
        const gidRes = await api.checkPOSIXID('gid', res.id);
        setUidCheck(gidRes.unique ? 'unique' : 'taken_group');
      } else {
        setUidCheck('unique');
      }
    } catch (e) {
      if (e instanceof APIError) setError(e.message);
    }
  };

  const handleCheckUID = async () => {
    const num = Number(uidNumber);
    if (!Number.isInteger(num) || num <= 0) return;
    try {
      const res = await api.checkPOSIXID('uid', num);
      if (!res.unique) {
        setUidCheck('taken');
        return;
      }
      if (userPrivateGroup) {
        const gidRes = await api.checkPOSIXID('gid', num);
        setUidCheck(gidRes.unique ? 'unique' : 'taken_group');
        return;
      }
      setUidCheck('unique');
    } catch (e) {
      if (e instanceof APIError) setError(e.message);
    }
  };

  const toggleGroup = (dn: string) => {
    setSelectedGroups((prev) => (prev.includes(dn) ? prev.filter((g) => g !== dn) : [...prev, dn]));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const trimmedOtherMailbox = otherMailbox.trim();
    if (me.capabilities.supports_other_mailbox && canEdit('otherMailbox') && trimmedOtherMailbox && !isValidEmail(trimmedOtherMailbox)) {
      setError(t('users.invalidEmail', { field: otherMailboxLabel }));
      return;
    }
    setSubmitting(true);
    try {
      const payload: Record<string, unknown> = {
        username,
        display_name: displayName || `${givenName} ${sn}`.trim() || username,
        given_name: givenName,
        sn,
        mail,
        telephone_number: telephone,
        mobile,
        title,
        department,
        company,
        l: locality,
        description,
        target_ou: targetOU || defaultOU,
        password,
        enabled,
        must_change_password: mustChange,
        password_never_expires: neverExpires,
        groups: selectedGroups,
      };
      if (cn.trim() && (canEdit('cn') || canEdit('name'))) {
        payload.cn = cn.trim();
      }
      if (me.capabilities.supports_middle_name && canEdit('middleName')) {
        payload.middle_name = middleName;
      }
      if (me.capabilities.supports_other_mailbox && canEdit('otherMailbox') && trimmedOtherMailbox) {
        payload.other_mailbox = trimmedOtherMailbox;
      }
      if (me.capabilities.supports_telegram && canEdit('telegram')) {
        payload.telegram = telegram;
      }
      if (me.capabilities.posix_enabled) {
        payload.auto_allocate_posix = autoPOSIX;
        payload.user_private_group = userPrivateGroup;
        if (!autoPOSIX || uidNumber || (!userPrivateGroup && gidNumber) || homeDir || loginShell || gecos.trim()) {
          payload.posix = {
            uid_number: uidNumber ? Number(uidNumber) : null,
            gid_number: userPrivateGroup ? null : (gidNumber ? Number(gidNumber) : null),
            home_directory: homeDir,
            login_shell: loginShell,
            ...(gecos.trim() ? { gecos: gecos.trim() } : {}),
          };
        }
      }
      const created = await api.createUser(payload);
      if (pendingAvatar) {
        await api.uploadUserAvatar(created.id, pendingAvatar.blob, pendingAvatar.filename);
      }
      await qc.invalidateQueries({ queryKey: ['users'] });
      navigate(`/users/${created.id}`);
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to create user');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="mx-auto max-w-3xl space-y-5">
      <div className="flex items-center gap-3">
        <Link to="/users" className="rounded-lg border border-slate-200 bg-white p-2 text-slate-600 hover:bg-slate-50">
          <ArrowLeft className="h-4 w-4" />
        </Link>
        <h1 className="text-2xl font-bold text-slate-900">
          {isOperator ? t('users.operatorCreateTitle') : t('users.createTitle')}
        </h1>
      </div>

      {error && (
        <div className="flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
          <span className="min-w-0 [overflow-wrap:anywhere]">{error}</span>
        </div>
      )}

      <form onSubmit={handleSubmit} className="space-y-6">
        {/* Identity & Attributes */}
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs space-y-4">
          <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500">{t('users.profileSection')}</h2>
          {canSetAvatar && (
            <div className="flex flex-wrap items-center gap-4 rounded-lg border border-slate-200 bg-slate-50/70 p-3">
              <UserAvatar
                name={displayName || `${givenName} ${sn}`.trim()}
                username={username}
                src={pendingAvatar?.previewUrl ?? null}
                size="lg"
              />
              <div className="space-y-1.5">
                <div className="text-xs font-medium text-slate-700">{t('avatar.section')}</div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setAvatarModalOpen(true)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    <Camera className="h-3.5 w-3.5" />
                    <span>{pendingAvatar ? t('avatar.changeBtn') : t('avatar.uploadBtn')}</span>
                  </button>
                  {pendingAvatar && (
                    <button
                      type="button"
                      onClick={() => setPendingAvatar(null)}
                      className="inline-flex items-center gap-1 rounded-lg border border-rose-200 bg-white px-3 py-1.5 text-xs font-medium text-rose-700 hover:bg-rose-50"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      <span>{t('avatar.removeBtn')}</span>
                    </button>
                  )}
                </div>
              </div>
            </div>
          )}
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.username')} *</label>
              <input
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm focus:border-indigo-500 focus:outline-none"
              />
            </div>

            {(canEdit('cn') || canEdit('name')) && (
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">
                  {t('users.cn')} {(isReq('cn') || isReq('name')) && '*'}
                </label>
                <input
                  type="text"
                  required={isReq('cn') || isReq('name')}
                  placeholder={cnPlaceholder}
                  value={cn}
                  onChange={(e) => setCn(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}

            {canEdit('displayName') && (
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">
                  {t('users.displayName')} {isReq('displayName') && '*'}
                </label>
                <input
                  type="text"
                  required={isReq('displayName')}
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}

            {canEdit('givenName') && (
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">
                  {t('users.givenName')} {isReq('givenName') && '*'}
                </label>
                <input
                  type="text"
                  required={isReq('givenName')}
                  value={givenName}
                  onChange={(e) => setGivenName(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}

            {me.capabilities.supports_middle_name && canEdit('middleName') && (
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">
                  {t('users.middleName')} {isReq('middleName') && '*'}
                </label>
                <input
                  type="text"
                  required={isReq('middleName')}
                  value={middleName}
                  onChange={(e) => setMiddleName(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}

            {canEdit('sn') && (
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">
                  {t('users.sn')} {isReq('sn') && '*'}
                </label>
                <input
                  type="text"
                  required={isReq('sn')}
                  value={sn}
                  onChange={(e) => setSn(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}

            {canEdit('mail') && (
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">
                  {t('users.mail')} {isReq('mail') && '*'}
                </label>
                <input
                  type="email"
                  required={isReq('mail')}
                  value={mail}
                  onChange={(e) => setMail(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}

            {me.capabilities.supports_other_mailbox && canEdit('otherMailbox') && (
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">
                  {otherMailboxLabel} {isReq('otherMailbox') && '*'}
                </label>
                <input
                  type="email"
                  required={isReq('otherMailbox')}
                  value={otherMailbox}
                  onChange={(e) => setOtherMailbox(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}

            {canEdit('telephoneNumber') && (
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.telephone')}</label>
                <input
                  type="text"
                  value={telephone}
                  onChange={(e) => setTelephone(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}

            {canEdit('mobile') && (
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">
                  {t('users.mobile')} {isReq('mobile') && '*'}
                </label>
                <input
                  type="text"
                  required={isReq('mobile')}
                  value={mobile}
                  onChange={(e) => setMobile(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}

            {canEdit('title') && (
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.titleField')}</label>
                <input
                  type="text"
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}

            {canEdit('department') && (
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.department')}</label>
                <input
                  type="text"
                  value={department}
                  onChange={(e) => setDepartment(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}

            {canEdit('company') && (
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">
                  {t('users.company')} {isReq('company') && '*'}
                </label>
                <input
                  type="text"
                  required={isReq('company')}
                  value={company}
                  onChange={(e) => setCompany(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}

            {(canEdit('l') || canEdit('locality')) && (
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">
                  {t('users.locality')} {(isReq('l') || isReq('locality')) && '*'}
                </label>
                <input
                  type="text"
                  required={isReq('l') || isReq('locality')}
                  value={locality}
                  onChange={(e) => setLocality(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}

            {me.capabilities.supports_telegram && canEdit('telegram') && (
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">
                  {t('users.telegram')} {isReq('telegram') && '*'}
                </label>
                <input
                  type="text"
                  required={isReq('telegram')}
                  placeholder="@username"
                  value={telegram}
                  onChange={(e) => setTelegram(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}

            {canEdit('description') && (
              <div className="sm:col-span-2">
                <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.description')}</label>
                <input
                  type="text"
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}
          </div>

          {/* Target OU */}
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.targetOU')}</label>
            {isOperator ? (
              <input
                type="text"
                readOnly
                value={targetOU}
                className="w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-600"
              />
            ) : (
              <select
                value={targetOU}
                onChange={(e) => setTargetOU(e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs focus:border-indigo-500 focus:outline-none"
              >
                {defaultOU && !allOUs.some((o) => o.dn === defaultOU) && (
                  <option value={defaultOU}>{defaultOU}</option>
                )}
                {allOUs.map((o) => (
                  <option key={o.dn} value={o.dn}>
                    {o.dn}
                  </option>
                ))}
              </select>
            )}
          </div>
        </section>

        {/* Password & Flags */}
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs space-y-4">
          <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500">{t('users.password')}</h2>
          <div className="flex gap-2">
            <input
              type="text"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Initial password (set over TLS)"
              className="flex-1 rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm focus:border-indigo-500 focus:outline-none"
            />
            <button
              type="button"
              onClick={() => setPwModalOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-2 text-sm font-medium text-indigo-700 hover:bg-indigo-100"
            >
              <KeyRound className="h-4 w-4" />
              {t('users.generatePassword')}
            </button>
          </div>

          <div className="flex flex-wrap gap-4 text-sm text-slate-700">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} className="accent-indigo-600" />
              <span>{t('users.accountEnabled')}</span>
            </label>
            {me.capabilities.supports_must_change_password && (
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={mustChange} onChange={(e) => setMustChange(e.target.checked)} className="accent-indigo-600" />
                <span>{t('users.mustChangePassword')}</span>
              </label>
            )}
            {me.capabilities.supports_uac && (
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={neverExpires} onChange={(e) => setNeverExpires(e.target.checked)} className="accent-indigo-600" />
                <span>{t('users.passwordNeverExpires')}</span>
              </label>
            )}
          </div>
        </section>

        {/* POSIX section when RFC2307 enabled */}
        {me.capabilities.posix_enabled && (canEdit('posix') || canEdit('uidNumber')) && (
          <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500">{t('users.posixSection')}</h2>
              <div className="flex flex-wrap items-center gap-4">
                <label className="flex items-center gap-2 text-xs font-medium text-slate-700">
                  <input type="checkbox" checked={autoPOSIX} onChange={(e) => setAutoPOSIX(e.target.checked)} className="accent-indigo-600" />
                  <span>{t('users.autoAllocate')}</span>
                </label>
                <label className="flex items-center gap-2 text-xs font-medium text-slate-700">
                  <input
                    type="checkbox"
                    checked={userPrivateGroup}
                    onChange={(e) => {
                      setUserPrivateGroup(e.target.checked);
                      setUidCheck('idle');
                    }}
                    className="accent-indigo-600"
                  />
                  <span>{t('users.userPrivateGroup')}</span>
                </label>
              </div>
            </div>
            {userPrivateGroup && (
              <p className="text-xs text-slate-500">{t('users.userPrivateGroupHint')}</p>
            )}
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.uidNumber')}</label>
                <div className="flex gap-1.5">
                  <input
                    type="number"
                    disabled={autoPOSIX}
                    value={uidNumber}
                    onChange={(e) => {
                      setUidNumber(e.target.value);
                      setUidCheck('idle');
                    }}
                    placeholder={autoPOSIX ? 'Auto' : String(me.directory.posix.uid_min)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm disabled:bg-slate-50"
                  />
                  <button
                    type="button"
                    onClick={handleAllocUID}
                    title={t('users.autoAllocate')}
                    className="rounded-lg border border-slate-300 px-2.5 text-xs text-slate-700 hover:bg-slate-50"
                  >
                    <Sparkles className="h-4 w-4" />
                  </button>
                  {!autoPOSIX && uidNumber && (
                    <button
                      type="button"
                      onClick={handleCheckUID}
                      className="rounded-lg border border-slate-300 px-2.5 text-xs text-slate-700 hover:bg-slate-50"
                    >
                      {t('users.checkUnique')}
                    </button>
                  )}
                </div>
                {uidCheck === 'unique' && (
                  <p className="mt-1 flex items-center gap-1 text-xs text-emerald-700">
                    <CheckCircle2 className="h-3.5 w-3.5" /> {t('users.idUnique')}
                  </p>
                )}
                {uidCheck === 'taken' && (
                  <p className="mt-1 flex items-center gap-1 text-xs text-rose-700">
                    <AlertCircle className="h-3.5 w-3.5" /> {t('users.idTaken')}
                  </p>
                )}
                {uidCheck === 'taken_group' && (
                  <p className="mt-1 flex items-center gap-1 text-xs text-rose-700">
                    <AlertCircle className="h-3.5 w-3.5" /> {t('users.idTakenByGroup')}
                  </p>
                )}
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.gidNumber')}</label>
                <input
                  type="number"
                  disabled={userPrivateGroup}
                  value={userPrivateGroup ? uidNumber : gidNumber}
                  onChange={(e) => setGidNumber(e.target.value)}
                  placeholder={
                    userPrivateGroup
                      ? (autoPOSIX ? t('users.gidSameAsUid') : '= UID')
                      : (me.directory.posix.default_gid > 0 ? String(me.directory.posix.default_gid) : '')
                  }
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm disabled:bg-slate-50"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.homeDirectory')}</label>
                <input
                  type="text"
                  value={homeDir}
                  onChange={(e) => setHomeDir(e.target.value)}
                  placeholder={me.directory.posix.home_dir_template.replace('{{.Username}}', username || 'user')}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.loginShell')}</label>
                <input
                  type="text"
                  value={loginShell}
                  onChange={(e) => setLoginShell(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm"
                />
              </div>
              <div className="sm:col-span-2">
                <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.gecos')}</label>
                <input
                  type="text"
                  value={gecos}
                  onChange={(e) => setGecos(e.target.value)}
                  placeholder={t('users.gecosPlaceholder')}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm"
                />
                <p className="mt-1 text-[11px] text-slate-500">{t('users.gecosHint')}</p>
              </div>
            </div>
          </section>
        )}

        {/* Initial Groups */}
        {(assignableGroupsQ.data?.items.length ?? 0) > 0 && (
          <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs space-y-3">
            <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500">{t('users.groups')}</h2>
            <div className="grid max-h-48 gap-2 overflow-y-auto sm:grid-cols-2">
              {assignableGroupsQ.data!.items.map((g) => (
                <label
                  key={g.dn}
                  className="flex items-center gap-2 rounded-lg border border-slate-200 px-3 py-2 text-sm hover:bg-slate-50 cursor-pointer"
                >
                  <input
                    type="checkbox"
                    checked={selectedGroups.includes(g.dn)}
                    onChange={() => toggleGroup(g.dn)}
                    className="accent-indigo-600"
                  />
                  <span className="truncate font-medium text-slate-800">{g.name}</span>
                </label>
              ))}
            </div>
          </section>
        )}

        <div className="flex justify-end gap-3">
          <Link to="/users" className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50">
            {t('app.cancel')}
          </Link>
          <button
            type="submit"
            disabled={submitting || uidCheck === 'taken' || uidCheck === 'taken_group'}
            className="rounded-lg bg-indigo-600 px-5 py-2 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
          >
            {t('app.create')}
          </button>
        </div>
      </form>

      <PasswordGeneratorModal
        open={pwModalOpen}
        minLength={me.directory.password_min_length}
        onClose={() => setPwModalOpen(false)}
        onApply={(pw) => setPassword(pw)}
      />

      <AvatarUploadModal
        open={avatarModalOpen}
        initialImageUrl={pendingAvatar?.previewUrl ?? null}
        initialFormat={pendingAvatar?.format}
        maxSizePx={me.directory.avatar?.max_size_px ?? 290}
        maxBytes={me.directory.avatar?.max_bytes ?? 102400}
        onClose={() => setAvatarModalOpen(false)}
        onConfirm={(res) => {
          setPendingAvatar(res);
          setAvatarModalOpen(false);
        }}
        onRemove={
          pendingAvatar
            ? () => {
                setPendingAvatar(null);
                setAvatarModalOpen(false);
              }
            : undefined
        }
      />
    </div>
  );
}
