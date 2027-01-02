import React, { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Search, Plus, Shield, UsersRound, X, Sparkles } from 'lucide-react';
import {
  ADGroupCategory,
  ADGroupScope,
  api,
  APIError,
  hasCap,
  ObjectScope,
  OUNode,
} from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { GroupBadges } from '../components/GroupBadges';
import { Pagination } from '../components/Pagination';
import { isValidEmail } from '../utils/fields';

function parseScope(raw: string | null): ObjectScope {
  if (raw === 'all' || raw === 'system' || raw === 'organization') {
    return raw;
  }
  return 'organization';
}

function flattenOUs(nodes: OUNode[]): OUNode[] {
  const out: OUNode[] = [];
  const walk = (n: OUNode) => {
    out.push(n);
    n.children?.forEach(walk);
  };
  nodes.forEach(walk);
  return out;
}

export function GroupsPage() {
  const { t } = useTranslation();
  const { me } = useAuth();
  const qc = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();

  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [modalOpen, setModalOpen] = useState(false);

  const scope = parseScope(searchParams.get('scope'));
  const kindFilter = searchParams.get('kind') ?? '';
  const categoryFilter = searchParams.get('category') ?? '';
  const groupScopeFilter = searchParams.get('group_scope') ?? '';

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

  const defaultTargetOU = me?.policy.default_group_ou || me?.directory.group_base_dn || '';
  const [name, setName] = useState('');
  const [desc, setDesc] = useState('');
  const [mail, setMail] = useState('');
  const [targetOU, setTargetOU] = useState('');
  const [kind, setKind] = useState(me?.capabilities.group_kinds[0] ?? 'ad_group');
  const [groupCategory, setGroupCategory] = useState<ADGroupCategory>('security');
  const [groupScope, setGroupScope] = useState<ADGroupScope>('global');
  const [gidNumber, setGidNumber] = useState('');
  const [autoPOSIX, setAutoPOSIX] = useState(true);
  const [err, setErr] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const q = useQuery({
    queryKey: [
      'groups',
      { search, scope, kind: kindFilter, category: categoryFilter, group_scope: groupScopeFilter, page, pageSize },
    ],
    queryFn: () =>
      api.listGroups({
        search,
        scope,
        kind: kindFilter || undefined,
        category: categoryFilter || undefined,
        group_scope: groupScopeFilter || undefined,
        page,
        page_size: pageSize,
      }),
  });

  const ouTreeQ = useQuery({
    queryKey: ['ouTree'],
    queryFn: api.ouTree,
    enabled: modalOpen && Boolean(me?.capabilities.supports_ou_tree),
  });

  if (!me) return null;

  const canCreate = hasCap(me.policy, 'groups', 'create');
  const supportsADGroupTypes = Boolean(me.capabilities.supports_ad_group_types);
  const supportsGroupMail = Boolean(me.capabilities.supports_group_mail);
  const allOUs = ouTreeQ.data ? flattenOUs(ouTreeQ.data.tree) : [];

  const openCreateModal = () => {
    setErr(null);
    setTargetOU(defaultTargetOU);
    setGroupCategory('security');
    setGroupScope('global');
    setMail('');
    setModalOpen(true);
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    const trimmedMail = mail.trim();
    if (supportsGroupMail && trimmedMail && !isValidEmail(trimmedMail)) {
      setErr(t('users.invalidEmail', { field: t('groups.mail') }));
      return;
    }
    setSubmitting(true);
    try {
      const payload: Record<string, unknown> = {
        name,
        description: desc,
        kind,
        auto_allocate_posix: autoPOSIX,
        gid_number: gidNumber ? Number(gidNumber) : null,
      };
      if (targetOU.trim()) {
        payload.target_ou = targetOU.trim();
      }
      if (supportsADGroupTypes) {
        payload.group_category = groupCategory;
        payload.group_scope = groupScope;
      }
      if (supportsGroupMail && trimmedMail) {
        payload.mail = trimmedMail;
      }
      await api.createGroup(payload);
      await qc.invalidateQueries({ queryKey: ['groups'] });
      setModalOpen(false);
      setName('');
      setDesc('');
      setMail('');
      setGidNumber('');
    } catch (error) {
      setErr(error instanceof APIError ? error.message : String(error));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-bold text-slate-900">{t('groups.title')}</h1>
        {canCreate && (
          <button
            type="button"
            onClick={openCreateModal}
            className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700"
          >
            <Plus className="h-4 w-4" />
            <span>{t('groups.createTitle')}</span>
          </button>
        )}
      </div>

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
            placeholder={t('groups.searchPlaceholder')}
            className="w-full rounded-lg border border-slate-300 py-2 pl-9 pr-3 text-sm focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-100"
          />
        </div>
        <select
          aria-label={t('groups.scopeOrganization')}
          value={scope}
          onChange={(e) => updateParam('scope', e.target.value, 'organization')}
          className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-700 focus:border-indigo-500 focus:outline-none"
        >
          <option value="organization">{t('groups.scopeOrganization')}</option>
          <option value="all">{t('groups.scopeAll')}</option>
          <option value="system">{t('groups.scopeSystem')}</option>
        </select>
        {supportsADGroupTypes && (
          <>
            <select
              aria-label={t('groups.category')}
              value={categoryFilter}
              onChange={(e) => updateParam('category', e.target.value)}
              className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-700 focus:border-indigo-500 focus:outline-none"
            >
              <option value="">{t('groups.categoryAll')}</option>
              <option value="security">{t('groups.categorySecurity')}</option>
              <option value="distribution">{t('groups.categoryDistribution')}</option>
            </select>
            <select
              aria-label={t('groups.adScope')}
              value={groupScopeFilter}
              onChange={(e) => updateParam('group_scope', e.target.value)}
              className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-700 focus:border-indigo-500 focus:outline-none"
            >
              <option value="">{t('groups.adScopeAll')}</option>
              <option value="global">{t('groups.scopeGlobal')}</option>
              <option value="domain_local">{t('groups.scopeDomainLocal')}</option>
              <option value="universal">{t('groups.scopeUniversal')}</option>
              <option value="builtin_local">{t('groups.scopeBuiltinLocal')}</option>
            </select>
          </>
        )}
        {me.capabilities.group_kinds.length > 1 && (
          <select
            aria-label={t('groups.kind')}
            value={kindFilter}
            onChange={(e) => updateParam('kind', e.target.value)}
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-700 focus:border-indigo-500 focus:outline-none"
          >
            <option value="">{t('groups.kindAll')}</option>
            {me.capabilities.group_kinds.map((k) => (
              <option key={k} value={k}>
                {k}
              </option>
            ))}
          </select>
        )}
      </div>

      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-2xs">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-500">
              <tr>
                <th className="px-4 py-3">{t('groups.name')}</th>
                <th className="px-4 py-3">{t('groups.kind')}</th>
                <th className="px-4 py-3">{t('groups.description')}</th>
                <th className="px-4 py-3">{t('groups.memberCount')}</th>
                <th className="px-4 py-3">{t('users.ou')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {q.isLoading ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-slate-500">{t('app.loading')}</td>
                </tr>
              ) : q.isError ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-rose-700 [overflow-wrap:anywhere]">
                    {q.error instanceof Error ? q.error.message : String(q.error)}
                  </td>
                </tr>
              ) : (q.data?.items.length ?? 0) === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-slate-500">{t('app.noData')}</td>
                </tr>
              ) : (
                q.data!.items.map((g) => (
                  <tr key={g.id} className="hover:bg-slate-50/80">
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <UsersRound className="h-4 w-4 text-slate-400" />
                        <Link to={`/groups/${g.id}`} className="font-semibold text-indigo-600 hover:underline">
                          {g.name}
                        </Link>
                        {g.protected && (
                          <span className="inline-flex items-center gap-0.5 rounded-full bg-amber-50 px-2 py-0.5 text-[11px] text-amber-800 border border-amber-200">
                            <Shield className="h-2.5 w-2.5" /> {t('users.protected')}
                          </span>
                        )}
                        {g.system && (
                          <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-600 border border-slate-200">
                            {t('groups.systemBadge')}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <GroupBadges
                        category={g.group_category}
                        scope={g.group_scope}
                        fallbackKind={g.kind}
                      />
                    </td>
                    <td className="px-4 py-3 text-slate-600">
                      <div>{g.description || '—'}</div>
                      {g.mail && <div className="font-mono text-xs text-slate-400">{g.mail}</div>}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-700">{g.member_count}</td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-500 max-w-xs truncate" title={g.ou}>{g.ou}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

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

      {/* Create Group Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/60 p-4">
          <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 shadow-2xl max-h-[90vh] overflow-y-auto">
            <div className="mb-4 flex items-center justify-between">
              <h2 className="text-lg font-bold text-slate-900">{t('groups.createTitle')}</h2>
              <button type="button" onClick={() => setModalOpen(false)} className="rounded p-1 text-slate-400 hover:bg-slate-100">
                <X className="h-4 w-4" />
              </button>
            </div>
            {err && <div className="mb-3 rounded-lg bg-rose-50 px-3 py-2 text-xs text-rose-800 [overflow-wrap:anywhere]">{err}</div>}
            <form onSubmit={handleCreate} className="space-y-4">
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">{t('groups.name')} *</label>
                <input
                  type="text"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
              {allOUs.length > 0 && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('groups.targetOU')}</label>
                  <select
                    aria-label={t('groups.targetOU')}
                    value={targetOU}
                    onChange={(e) => setTargetOU(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs"
                  >
                    {targetOU && !allOUs.some((o) => o.dn.toLowerCase() === targetOU.toLowerCase()) && (
                      <option value={targetOU}>{targetOU}</option>
                    )}
                    {allOUs.map((o) => (
                      <option key={o.dn} value={o.dn}>
                        {o.dn}
                      </option>
                    ))}
                  </select>
                </div>
              )}
              {supportsADGroupTypes && (
                <div className="grid gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-slate-700">{t('groups.category')}</label>
                    <select
                      aria-label={t('groups.category')}
                      value={groupCategory}
                      onChange={(e) => setGroupCategory(e.target.value as ADGroupCategory)}
                      className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm"
                    >
                      <option value="security">{t('groups.categorySecurity')}</option>
                      <option value="distribution">{t('groups.categoryDistribution')}</option>
                    </select>
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-slate-700">{t('groups.adScope')}</label>
                    <select
                      aria-label={t('groups.adScope')}
                      value={groupScope}
                      onChange={(e) => setGroupScope(e.target.value as ADGroupScope)}
                      className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm"
                    >
                      <option value="global">{t('groups.scopeGlobal')}</option>
                      <option value="domain_local">{t('groups.scopeDomainLocal')}</option>
                      <option value="universal">{t('groups.scopeUniversal')}</option>
                    </select>
                  </div>
                </div>
              )}
              {me.capabilities.group_kinds.length > 1 && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('groups.kind')}</label>
                  <select
                    value={kind}
                    onChange={(e) => setKind(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm"
                  >
                    {me.capabilities.group_kinds.map((k) => (
                      <option key={k} value={k}>{k}</option>
                    ))}
                  </select>
                </div>
              )}
              {supportsGroupMail && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-700">{t('groups.mail')}</label>
                  <input
                    type="email"
                    value={mail}
                    onChange={(e) => setMail(e.target.value)}
                    placeholder={t('groups.mailPlaceholder')}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                  />
                </div>
              )}
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700">{t('groups.description')}</label>
                <input
                  type="text"
                  value={desc}
                  onChange={(e) => setDesc(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
              {(me.capabilities.posix_enabled || kind === 'posixGroup') && (
                <div className="space-y-2">
                  <label className="flex items-center gap-2 text-xs text-slate-700">
                    <input type="checkbox" checked={autoPOSIX} onChange={(e) => setAutoPOSIX(e.target.checked)} className="accent-indigo-600" />
                    <span>{t('users.autoAllocate')} (gidNumber)</span>
                  </label>
                  {!autoPOSIX && (
                    <div className="flex gap-1.5">
                      <input
                        type="number"
                        value={gidNumber}
                        onChange={(e) => setGidNumber(e.target.value)}
                        placeholder={String(me.directory.posix.gid_min)}
                        className="w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-sm"
                      />
                      <button
                        type="button"
                        onClick={async () => {
                          const r = await api.nextPOSIXID('gid');
                          setGidNumber(String(r.id));
                        }}
                        className="rounded-lg border border-slate-300 px-2"
                      >
                        <Sparkles className="h-4 w-4 text-slate-600" />
                      </button>
                    </div>
                  )}
                </div>
              )}
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setModalOpen(false)}
                  className="rounded-lg border border-slate-300 px-4 py-2 text-sm font-medium text-slate-700"
                >
                  {t('app.cancel')}
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700 disabled:opacity-50"
                >
                  {t('app.create')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
