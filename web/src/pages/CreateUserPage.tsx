import React, { useState, useEffect, useMemo } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { ArrowLeft, KeyRound, Sparkles, CheckCircle2, AlertCircle, Camera, Trash2, RotateCcw } from 'lucide-react';
import { api, APIError, fieldAllowed, hasCap, ObjectScope, OUNode, UIUserCreateFieldConfig } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { PasswordGeneratorModal } from '../components/PasswordGeneratorModal';
import { UserAvatar } from '../components/UserAvatar';
import { AvatarUploadModal, CroppedAvatarResult } from '../components/AvatarUploadModal';
import { isValidEmail, resolveLocalizedLabel } from '../utils/fields';
import { evaluateUserCreateAutofill, isASCIIOnly, resolveCreateFormMode } from '../utils/userCreate';

const STANDARD_LDAP_ATTRS = new Set([
  'username',
  'cn',
  'displayName',
  'givenName',
  'middleName',
  'sn',
  'mail',
  'otherMailbox',
  'telephoneNumber',
  'mobile',
  'title',
  'department',
  'physicalDeliveryOfficeName',
  'roomNumber',
  'company',
  'l',
  'telegram',
  'description',
  'gecos',
  'userPrincipalName',
]);

const PREVIEW_ATTR_ORDER = [
  'username',
  'cn',
  'displayName',
  'mail',
  'gecos',
  'userPrincipalName',
  'company',
  'l',
  'department',
  'physicalDeliveryOfficeName',
  'roomNumber',
  'title',
  'description',
];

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
  const ucCfg = me?.ui?.user_create;
  const modeInfo = useMemo(
    () => resolveCreateFormMode(ucCfg, me?.policy.ui_mode ?? 'tree'),
    [ucCfg, me?.policy.ui_mode],
  );

  const [formView, setFormView] = useState<'simplified' | 'standard'>(() =>
    modeInfo.defaultSimplified ? 'simplified' : 'standard',
  );
  const [formViewTouched, setFormViewTouched] = useState(false);

  useEffect(() => {
    if (!formViewTouched) {
      setFormView(modeInfo.defaultSimplified ? 'simplified' : 'standard');
    }
  }, [modeInfo.defaultSimplified, formViewTouched]);

  const isSimplified = modeInfo.simplifiedAvailable && formView === 'simplified';

  // Standard form state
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
  const [office, setOffice] = useState('');
  const [roomNumber, setRoomNumber] = useState('');
  const [company, setCompany] = useState('');
  const [locality, setLocality] = useState('');
  const [telegram, setTelegram] = useState('');
  const [description, setDescription] = useState('');

  // Simplified form dynamic field state
  const [simplifiedValues, setSimplifiedValues] = useState<Record<string, string>>({});
  const [usernameManuallyEdited, setUsernameManuallyEdited] = useState(false);

  // Shared account / OU / groups state
  const [targetOU, setTargetOU] = useState(defaultOU);
  const [password, setPassword] = useState('');
  const [mustChange, setMustChange] = useState(ucCfg?.defaults.must_change_password ?? true);
  const [neverExpires, setNeverExpires] = useState(ucCfg?.defaults.password_never_expires ?? false);
  const [enabled, setEnabled] = useState(ucCfg?.defaults.enabled ?? true);
  const [selectedGroups, setSelectedGroups] = useState<string[]>([]);
  const [showSystemGroups, setShowSystemGroups] = useState(false);

  // POSIX state
  const configuredDefaultShell =
    (isSimplified && ucCfg?.defaults.login_shell) || me?.directory.posix.default_shell || '/bin/bash';
  const [enablePOSIX, setEnablePOSIX] = useState(ucCfg?.defaults.enable_posix ?? false);
  const [autoPOSIX, setAutoPOSIX] = useState(me?.directory.posix.auto_allocate ?? true);
  const [userPrivateGroup, setUserPrivateGroup] = useState(me?.directory.posix.user_private_group ?? false);
  const [uidNumber, setUidNumber] = useState('');
  const [gidNumber, setGidNumber] = useState('');
  const [homeDir, setHomeDir] = useState('');
  const [loginShell, setLoginShell] = useState(configuredDefaultShell);
  const [loginShellEdited, setLoginShellEdited] = useState(false);
  const [gecos, setGecos] = useState('');
  const [uidCheck, setUidCheck] = useState<'idle' | 'unique' | 'taken' | 'taken_group'>('idle');

  const [pwModalOpen, setPwModalOpen] = useState(false);
  const [avatarModalOpen, setAvatarModalOpen] = useState(false);
  const [pendingAvatar, setPendingAvatar] = useState<CroppedAvatarResult | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!loginShellEdited) {
      setLoginShell(configuredDefaultShell);
    }
  }, [configuredDefaultShell, loginShellEdited]);

  useEffect(() => {
    if (!targetOU && defaultOU) {
      setTargetOU(defaultOU);
    }
  }, [defaultOU, targetOU]);

  useEffect(() => {
    return () => {
      if (pendingAvatar) URL.revokeObjectURL(pendingAvatar.previewUrl);
    };
  }, [pendingAvatar]);

  const autofillEval = useMemo(
    () =>
      evaluateUserCreateAutofill(ucCfg?.autofill, simplifiedValues, {
        usernameManuallyEdited,
      }),
    [ucCfg?.autofill, simplifiedValues, usernameManuallyEdited],
  );

  const canManageGroups =
    hasCap(me?.policy, 'users', 'manage_groups') || hasCap(me?.policy, 'groups', 'manage_members');
  const canToggleSystemGroups = !isOperator && canManageGroups;
  const groupScope: ObjectScope = canToggleSystemGroups && showSystemGroups ? 'all' : 'organization';

  const ouTreeQ = useQuery({
    queryKey: ['ouTree'],
    queryFn: api.ouTree,
    enabled: !isOperator,
  });
  const assignableGroupsQ = useQuery({
    queryKey: ['groups', 'assignable', groupScope],
    queryFn: () => api.listGroups({ assignable: true, scope: groupScope, page_size: 200 }),
    placeholderData: (prev) => prev,
  });

  const sortedAssignableGroups = useMemo(() => {
    const items = (assignableGroupsQ.data?.items ?? []).filter((g) => groupScope === 'all' || !g.system);
    return [...items].sort((a, b) => Number(Boolean(a.system)) - Number(Boolean(b.system)));
  }, [assignableGroupsQ.data?.items, groupScope]);
  const hasAssignableSystemGroups = Boolean(assignableGroupsQ.data?.has_assignable_system_groups);
  const showSystemGroupsToggle = canToggleSystemGroups && (showSystemGroups || hasAssignableSystemGroups);

  useEffect(() => {
    if (groupScope === 'organization' && assignableGroupsQ.data && !assignableGroupsQ.isPlaceholderData) {
      const visibleDNs = new Set(assignableGroupsQ.data.items.map((g) => g.dn.toLowerCase()));
      setSelectedGroups((prev) => {
        const next = prev.filter((dn) => visibleDNs.has(dn.toLowerCase()));
        return next.length === prev.length ? prev : next;
      });
    }
  }, [groupScope, assignableGroupsQ.data, assignableGroupsQ.isPlaceholderData]);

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

  const standardFieldLabel = (key: string): string => {
    switch (key) {
      case 'username':
        return t('users.username');
      case 'cn':
        return t('users.cn');
      case 'displayName':
        return t('users.displayName');
      case 'givenName':
        return t('users.givenName');
      case 'middleName':
        return t('users.middleName');
      case 'sn':
        return t('users.sn');
      case 'mail':
        return t('users.mail');
      case 'otherMailbox':
        return otherMailboxLabel;
      case 'telephoneNumber':
        return t('users.telephone');
      case 'mobile':
        return t('users.mobile');
      case 'title':
        return t('users.titleField');
      case 'department':
        return t('users.department');
      case 'physicalDeliveryOfficeName':
        return t('users.office');
      case 'roomNumber':
        return t('users.roomNumber');
      case 'company':
        return t('users.company');
      case 'l':
        return t('users.locality');
      case 'telegram':
        return t('users.telegram');
      case 'description':
        return t('users.description');
      case 'gecos':
        return t('users.gecos');
      case 'userPrincipalName':
        return 'UPN';
      default:
        return key;
    }
  };

  const resolveFieldLabel = (field: UIUserCreateFieldConfig): string => {
    const custom = resolveLocalizedLabel(field.label, i18n.language, '');
    if (custom) return custom;
    return standardFieldLabel(field.key);
  };

  const resolveFieldPlaceholder = (field: UIUserCreateFieldConfig): string => {
    const custom = resolveLocalizedLabel(field.placeholder, i18n.language, '');
    if (custom) return custom;
    if (field.key === 'telegram') return '@username';
    if (field.key === 'gecos') return t('users.gecosPlaceholder');
    if (field.key === 'cn') return cnPlaceholder;
    return '';
  };

  const isSimplifiedFieldVisible = (field: UIUserCreateFieldConfig): boolean => {
    const k = field.key;
    if (!STANDARD_LDAP_ATTRS.has(k)) {
      return true;
    }
    if (k === 'username') return true;
    if (k === 'middleName') return Boolean(me.capabilities.supports_middle_name) && canEdit('middleName');
    if (k === 'otherMailbox') return Boolean(me.capabilities.supports_other_mailbox) && canEdit('otherMailbox');
    if (k === 'roomNumber') return Boolean(me.capabilities.supports_room_number) && canEdit('roomNumber');
    if (k === 'telegram') return Boolean(me.capabilities.supports_telegram) && canEdit('telegram');
    if (k === 'physicalDeliveryOfficeName') return canEdit('physicalDeliveryOfficeName') || canEdit('office');
    if (k === 'l') return canEdit('l') || canEdit('locality');
    if (k === 'cn') return canEdit('cn') || canEdit('name');
    if (k === 'gecos') {
      const supported = Boolean(me.capabilities.posix_enabled) || me.capabilities.driver_name === 'samba-ad';
      return supported && (canEdit('gecos') || canEdit('posix') || canEdit('uidNumber'));
    }
    return canEdit(k);
  };

  const simplifiedFields = isSimplified && ucCfg ? ucCfg.fields.filter(isSimplifiedFieldVisible) : [];
  const simplifiedUsername =
    usernameManuallyEdited
      ? (simplifiedValues.username ?? '')
      : autofillEval.suggestedUsername || simplifiedValues.username || '';
  const simplifiedAvatarName =
    autofillEval.resolved.displayName ||
    simplifiedValues.displayName ||
    `${simplifiedValues.givenName ?? ''} ${simplifiedValues.sn ?? ''}`.trim();

  const previewItems = (() => {
    if (!isSimplified || !ucCfg?.sections.preview || !ucCfg.autofill) return [];
    const configuredKeys = Object.keys(ucCfg.autofill);
    if (configuredKeys.length === 0) return [];
    const ordered = [
      ...PREVIEW_ATTR_ORDER.filter((k) => configuredKeys.includes(k)),
      ...configuredKeys.filter((k) => !PREVIEW_ATTR_ORDER.includes(k)),
    ];
    return ordered.map((key) => {
      const explicitVal = key === 'username' ? simplifiedUsername.trim() : (simplifiedValues[key] ?? '').trim();
      const value = explicitVal || autofillEval.resolved[key] || '';
      return { key, value };
    });
  })();

  const effectiveSimplifiedGecos = (gecos.trim() || (simplifiedValues.gecos ?? '').trim() || autofillEval.resolved.gecos || '').trim();
  const simplifiedGecosInvalid = Boolean(effectiveSimplifiedGecos && !isASCIIOnly(effectiveSimplifiedGecos));

  const showPOSIXSection = (() => {
    if (!me.capabilities.posix_enabled || (!canEdit('posix') && !canEdit('uidNumber'))) {
      return false;
    }
    if (!isSimplified) return true;
    return ucCfg?.sections.posix !== 'hidden';
  })();

  const posixExpanded = !isSimplified || ucCfg?.sections.posix === 'always' || enablePOSIX;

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

  const handleToggleSystemGroups = (checked: boolean) => {
    setShowSystemGroups(checked);
    if (!checked) {
      const systemDNs = new Set(
        (assignableGroupsQ.data?.items ?? []).filter((g) => g.system).map((g) => g.dn.toLowerCase()),
      );
      setSelectedGroups((prev) => prev.filter((dn) => !systemDNs.has(dn.toLowerCase())));
    }
  };

  const handleSimplifiedFieldChange = (key: string, value: string) => {
    if (key === 'username') {
      setSimplifiedValues((prev) => ({ ...prev, username: value }));
      setUsernameManuallyEdited(value.trim() !== '');
      return;
    }
    setSimplifiedValues((prev) => ({ ...prev, [key]: value }));
  };

  const handleSubmitSimplified = async () => {
    if (!ucCfg) return;
    const effectiveUsername = simplifiedUsername.trim();
    if (!effectiveUsername) {
      setError(t('users.usernameRequired'));
      return;
    }

    for (const field of simplifiedFields) {
      const rawVal = field.key === 'username' ? effectiveUsername : (simplifiedValues[field.key] ?? '').trim();
      if (field.ascii_only && rawVal && !isASCIIOnly(rawVal)) {
        setError(t('users.asciiOnlyError', { field: resolveFieldLabel(field) }));
        return;
      }
    }

    const resolveAttr = (attr: string): string => {
      if (attr === 'username') return effectiveUsername;
      const direct = (simplifiedValues[attr] ?? '').trim();
      if (direct) return direct;
      return (autofillEval.resolved[attr] ?? '').trim();
    };

    const resolvedOtherMailbox = resolveAttr('otherMailbox');
    if (me.capabilities.supports_other_mailbox && resolvedOtherMailbox && !isValidEmail(resolvedOtherMailbox)) {
      const fieldCfg = simplifiedFields.find((f) => f.key === 'otherMailbox');
      const lbl = fieldCfg ? resolveFieldLabel(fieldCfg) : otherMailboxLabel;
      setError(t('users.invalidEmail', { field: lbl }));
      return;
    }

    const resolvedGecos = (gecos.trim() || resolveAttr('gecos')).trim();
    if (resolvedGecos && !isASCIIOnly(resolvedGecos)) {
      setError(t('users.gecosAsciiError'));
      return;
    }

    const resolvedGivenName = resolveAttr('givenName');
    const resolvedSurname = resolveAttr('sn');
    const resolvedDisplayName =
      resolveAttr('displayName') || `${resolvedGivenName} ${resolvedSurname}`.trim() || effectiveUsername;
    const resolvedCN = resolveAttr('cn');
    const resolvedUPN = resolveAttr('userPrincipalName');

    const useFlagsFromForm = ucCfg.sections.account_flags;
    const payload: Record<string, unknown> = {
      username: effectiveUsername,
      display_name: resolvedDisplayName,
      given_name: resolvedGivenName,
      sn: resolvedSurname,
      mail: resolveAttr('mail'),
      telephone_number: resolveAttr('telephoneNumber'),
      mobile: resolveAttr('mobile'),
      title: resolveAttr('title'),
      department: resolveAttr('department'),
      physical_delivery_office_name: resolveAttr('physicalDeliveryOfficeName'),
      company: resolveAttr('company'),
      l: resolveAttr('l'),
      description: resolveAttr('description'),
      target_ou: (ucCfg.sections.target_ou ? targetOU : defaultOU) || defaultOU,
      password,
      enabled: useFlagsFromForm ? enabled : ucCfg.defaults.enabled,
      must_change_password: useFlagsFromForm ? mustChange : ucCfg.defaults.must_change_password,
      password_never_expires: useFlagsFromForm ? neverExpires : ucCfg.defaults.password_never_expires,
      groups: ucCfg.sections.groups ? selectedGroups : [],
    };
    if (resolvedCN) {
      payload.cn = resolvedCN;
    }
    if (resolvedUPN) {
      payload.user_principal_name = resolvedUPN;
    }
    if (me.capabilities.supports_middle_name) {
      const mn = resolveAttr('middleName');
      if (mn) payload.middle_name = mn;
    }
    if (me.capabilities.supports_other_mailbox && resolvedOtherMailbox) {
      payload.other_mailbox = resolvedOtherMailbox;
    }
    if (me.capabilities.supports_room_number) {
      const rn = resolveAttr('roomNumber');
      if (rn) payload.room_number = rn;
    }
    if (me.capabilities.supports_telegram) {
      const tg = resolveAttr('telegram');
      if (tg) payload.telegram = tg;
    }

    const wantFullPOSIX =
      Boolean(me.capabilities.posix_enabled) &&
      (ucCfg.sections.posix === 'always' || (ucCfg.sections.posix === 'toggle' && enablePOSIX));

    if (wantFullPOSIX) {
      payload.auto_allocate_posix = autoPOSIX;
      payload.user_private_group = userPrivateGroup;
      if (!autoPOSIX || uidNumber || (!userPrivateGroup && gidNumber) || homeDir || loginShell || resolvedGecos) {
        payload.posix = {
          uid_number: uidNumber ? Number(uidNumber) : null,
          gid_number: userPrivateGroup ? null : (gidNumber ? Number(gidNumber) : null),
          home_directory: homeDir,
          login_shell: loginShell || configuredDefaultShell,
          ...(resolvedGecos ? { gecos: resolvedGecos } : {}),
        };
      }
    } else {
      payload.auto_allocate_posix = false;
      if (resolvedGecos) {
        payload.posix = { gecos: resolvedGecos };
      }
    }

    setSubmitting(true);
    try {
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

  const handleSubmitStandard = async () => {
    const trimmedOtherMailbox = otherMailbox.trim();
    if (
      me.capabilities.supports_other_mailbox &&
      canEdit('otherMailbox') &&
      trimmedOtherMailbox &&
      !isValidEmail(trimmedOtherMailbox)
    ) {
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
      if ((canEdit('physicalDeliveryOfficeName') || canEdit('office')) && office.trim()) {
        payload.physical_delivery_office_name = office.trim();
      }
      if (me.capabilities.supports_room_number && canEdit('roomNumber') && roomNumber.trim()) {
        payload.room_number = roomNumber.trim();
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
            login_shell: loginShell || configuredDefaultShell,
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

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (isSimplified) {
      await handleSubmitSimplified();
      return;
    }
    await handleSubmitStandard();
  };

  const activeUsernameForHome = (isSimplified ? simplifiedUsername : username).trim() || 'user';

  return (
    <div className="mx-auto max-w-3xl space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <Link to="/users" className="rounded-lg border border-slate-200 bg-white p-2 text-slate-600 hover:bg-slate-50">
            <ArrowLeft className="h-4 w-4" />
          </Link>
          <h1 className="text-2xl font-bold text-slate-900">
            {isOperator ? t('users.operatorCreateTitle') : t('users.createTitle')}
          </h1>
        </div>
        {modeInfo.canSwitchMode && (
          <div className="inline-flex rounded-lg border border-slate-200 bg-white p-0.5 text-xs font-medium shadow-2xs">
            <button
              type="button"
              onClick={() => {
                setFormView('simplified');
                setFormViewTouched(true);
                setError(null);
              }}
              className={`rounded-md px-3 py-1.5 transition-colors ${
                isSimplified ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-50'
              }`}
            >
              {t('users.simplifiedForm')}
            </button>
            <button
              type="button"
              onClick={() => {
                setFormView('standard');
                setFormViewTouched(true);
                setError(null);
              }}
              className={`rounded-md px-3 py-1.5 transition-colors ${
                !isSimplified ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-50'
              }`}
            >
              {t('users.fullForm')}
            </button>
          </div>
        )}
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
          {canSetAvatar && (!isSimplified || ucCfg?.sections.avatar) && (
            <div className="flex flex-wrap items-center gap-4 rounded-lg border border-slate-200 bg-slate-50/70 p-3">
              <UserAvatar
                name={isSimplified ? simplifiedAvatarName : displayName || `${givenName} ${sn}`.trim()}
                username={isSimplified ? simplifiedUsername : username}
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

          {isSimplified && ucCfg ? (
            <>
              <div className={ucCfg.layout === 'two_column' ? 'grid gap-4 sm:grid-cols-2' : 'space-y-4'}>
                {simplifiedFields.map((field) => {
                  const label = resolveFieldLabel(field);
                  const placeholder = resolveFieldPlaceholder(field);
                  const isUsernameField = field.key === 'username';
                  const hasAutoUsername = isUsernameField && Boolean(ucCfg.autofill?.username);
                  const fieldRequired = Boolean(field.required || (isUsernameField && !hasAutoUsername));
                  const val = isUsernameField ? simplifiedUsername : (simplifiedValues[field.key] ?? '');
                  const inputType =
                    field.input_type ||
                    (field.key === 'mail' || field.key === 'otherMailbox'
                      ? 'email'
                      : field.key === 'telephoneNumber' || field.key === 'mobile'
                        ? 'tel'
                        : 'text');
                  const isMono = isUsernameField || field.key === 'gecos';

                  return (
                    <div key={field.key}>
                      <label className="mb-1 block text-xs font-medium text-slate-700">
                        {label} {fieldRequired && '*'}
                      </label>
                      <div className={hasAutoUsername && usernameManuallyEdited ? 'flex gap-1.5' : ''}>
                        <input
                          type={inputType}
                          required={fieldRequired}
                          placeholder={placeholder}
                          value={val}
                          onChange={(e) => handleSimplifiedFieldChange(field.key, e.target.value)}
                          className={`w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none ${
                            isMono ? 'font-mono' : ''
                          }`}
                        />
                        {hasAutoUsername && usernameManuallyEdited && (
                          <button
                            type="button"
                            title={t('users.autoUsernameResetTitle')}
                            onClick={() => {
                              setUsernameManuallyEdited(false);
                              setSimplifiedValues((prev) => ({ ...prev, username: '' }));
                            }}
                            className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                          >
                            <RotateCcw className="h-3.5 w-3.5" />
                            <span>{t('users.autoUsernameReset')}</span>
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>

              {previewItems.length > 0 && (
                <div className="rounded-lg border border-indigo-100 bg-indigo-50/60 p-3.5 space-y-2">
                  <div>
                    <h3 className="text-xs font-semibold uppercase tracking-wide text-indigo-800">
                      {t('users.autofillPreviewTitle')}
                    </h3>
                    <p className="text-[11px] text-indigo-700/80">{t('users.autofillPreviewHint')}</p>
                  </div>
                  <dl className="grid gap-x-4 gap-y-1.5 text-xs sm:grid-cols-2">
                    {previewItems.map((item) => (
                      <div key={item.key} className="flex items-baseline justify-between gap-2 border-b border-indigo-100/80 pb-1">
                        <dt className="shrink-0 font-medium text-slate-600">{standardFieldLabel(item.key)}:</dt>
                        <dd className="min-w-0 truncate font-mono text-slate-900" title={item.value || '—'}>
                          {item.value || '—'}
                        </dd>
                      </div>
                    ))}
                  </dl>
                  {simplifiedGecosInvalid && (
                    <p className="flex items-center gap-1.5 text-xs text-rose-700">
                      <AlertCircle className="h-3.5 w-3.5 shrink-0" />
                      <span>{t('users.gecosAsciiError')}</span>
                    </p>
                  )}
                </div>
              )}
            </>
          ) : (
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

              {(canEdit('physicalDeliveryOfficeName') || canEdit('office')) && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">
                    {t('users.office')} {(isReq('physicalDeliveryOfficeName') || isReq('office')) && '*'}
                  </label>
                  <input
                    type="text"
                    required={isReq('physicalDeliveryOfficeName') || isReq('office')}
                    value={office}
                    onChange={(e) => setOffice(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
                  />
                </div>
              )}

              {me.capabilities.supports_room_number && canEdit('roomNumber') && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">
                    {t('users.roomNumber')} {isReq('roomNumber') && '*'}
                  </label>
                  <input
                    type="text"
                    required={isReq('roomNumber')}
                    value={roomNumber}
                    onChange={(e) => setRoomNumber(e.target.value)}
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
          )}

          {/* Target OU */}
          {(!isSimplified || ucCfg?.sections.target_ou) && (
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
          )}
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

          {(!isSimplified || ucCfg?.sections.account_flags) && (
            <div className="flex flex-wrap gap-4 text-sm text-slate-700">
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={enabled}
                  onChange={(e) => setEnabled(e.target.checked)}
                  className="accent-indigo-600"
                />
                <span>{t('users.accountEnabled')}</span>
              </label>
              {me.capabilities.supports_must_change_password && (
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={mustChange}
                    onChange={(e) => setMustChange(e.target.checked)}
                    className="accent-indigo-600"
                  />
                  <span>{t('users.mustChangePassword')}</span>
                </label>
              )}
              {me.capabilities.supports_uac && (
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={neverExpires}
                    onChange={(e) => setNeverExpires(e.target.checked)}
                    className="accent-indigo-600"
                  />
                  <span>{t('users.passwordNeverExpires')}</span>
                </label>
              )}
            </div>
          )}
        </section>

        {/* Initial Groups */}
        {(!isSimplified || ucCfg?.sections.groups) && (sortedAssignableGroups.length > 0 || showSystemGroupsToggle) && (
          <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs space-y-3">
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
            {sortedAssignableGroups.length === 0 ? (
              <p className="text-xs text-slate-400">{t('app.noData')}</p>
            ) : (
              <div className="grid max-h-48 gap-2 overflow-y-auto sm:grid-cols-2">
                {sortedAssignableGroups.map((g) => (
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
                    <span className="min-w-0 flex-1 truncate font-medium text-slate-800">{g.name}</span>
                    {g.system && (
                      <span className="shrink-0 rounded-full border border-slate-200 bg-slate-100 px-2 py-0.5 text-[10px] font-medium text-slate-600">
                        {t('groups.systemBadge')}
                      </span>
                    )}
                  </label>
                ))}
              </div>
            )}
          </section>
        )}

        {/* POSIX section when RFC2307 enabled */}
        {showPOSIXSection && (
          <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs space-y-4">
            {isSimplified && ucCfg?.sections.posix === 'toggle' ? (
              <div className="space-y-1.5">
                <label className="flex items-center gap-2.5 text-sm font-medium text-slate-800 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={enablePOSIX}
                    onChange={(e) => setEnablePOSIX(e.target.checked)}
                    className="h-4 w-4 accent-indigo-600"
                  />
                  <span>{t('users.enablePosixToggle')}</span>
                </label>
                {!enablePOSIX && <p className="text-xs text-slate-500">{t('users.enablePosixOffHint')}</p>}
              </div>
            ) : null}

            {posixExpanded && (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500">
                    {t('users.posixSection')}
                  </h2>
                  <div className="flex flex-wrap items-center gap-4">
                    <label className="flex items-center gap-2 text-xs font-medium text-slate-700">
                      <input
                        type="checkbox"
                        checked={autoPOSIX}
                        onChange={(e) => setAutoPOSIX(e.target.checked)}
                        className="accent-indigo-600"
                      />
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
                {userPrivateGroup && <p className="text-xs text-slate-500">{t('users.userPrivateGroupHint')}</p>}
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
                          ? autoPOSIX
                            ? t('users.gidSameAsUid')
                            : '= UID'
                          : me.directory.posix.default_gid > 0
                            ? String(me.directory.posix.default_gid)
                            : ''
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
                      placeholder={me.directory.posix.home_dir_template.replace('{{.Username}}', activeUsernameForHome)}
                      className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.loginShell')}</label>
                    <input
                      type="text"
                      value={loginShell}
                      placeholder={configuredDefaultShell}
                      onChange={(e) => {
                        setLoginShell(e.target.value);
                        setLoginShellEdited(true);
                      }}
                      className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm"
                    />
                  </div>
                  <div className="sm:col-span-2">
                    <label className="mb-1 block text-xs font-medium text-slate-700">{t('users.gecos')}</label>
                    <input
                      type="text"
                      value={gecos}
                      onChange={(e) => setGecos(e.target.value)}
                      placeholder={
                        isSimplified && autofillEval.resolved.gecos
                          ? t('users.cnAutoPreview', { value: autofillEval.resolved.gecos })
                          : t('users.gecosPlaceholder')
                      }
                      className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm"
                    />
                    <p className="mt-1 text-[11px] text-slate-500">{t('users.gecosHint')}</p>
                  </div>
                </div>
              </>
            )}
          </section>
        )}

        <div className="flex justify-end gap-3">
          <Link
            to="/users"
            className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
          >
            {t('app.cancel')}
          </Link>
          <button
            type="submit"
            disabled={
              submitting ||
              (posixExpanded && (uidCheck === 'taken' || uidCheck === 'taken_group')) ||
              (isSimplified && simplifiedGecosInvalid)
            }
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
