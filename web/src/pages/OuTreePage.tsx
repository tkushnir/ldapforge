import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Folder, FolderOpen, FolderPlus, Pencil, Trash2, Shield, ChevronRight, ChevronDown, AlertCircle } from 'lucide-react';
import { api, APIError, hasCap, OUNode } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { DnText } from '../components/DnText';
import { Pagination } from '../components/Pagination';

export function OuTreePage() {
  const { t } = useTranslation();
  const { me } = useAuth();
  const qc = useQueryClient();

  const [selected, setSelected] = useState<OUNode | null>(null);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [tab, setTab] = useState<'users' | 'groups'>('users');
  const [usersPage, setUsersPage] = useState(1);
  const [usersPageSize, setUsersPageSize] = useState(25);
  const [groupsPage, setGroupsPage] = useState(1);
  const [groupsPageSize, setGroupsPageSize] = useState(25);
  const [createName, setCreateName] = useState('');
  const [createDesc, setCreateDesc] = useState('');
  const [renameVal, setRenameVal] = useState('');
  const [mode, setMode] = useState<'idle' | 'create' | 'rename'>('idle');
  const [error, setError] = useState<string | null>(null);

  const treeQ = useQuery({ queryKey: ['ouTree'], queryFn: api.ouTree });
  const activeDN = selected?.dn || me?.directory.base_dn || '';
  const canReadUsers = hasCap(me?.policy, 'users', 'read');
  const canReadGroups = hasCap(me?.policy, 'groups', 'read') || hasCap(me?.policy, 'users', 'manage_groups');

  const usersQ = useQuery({
    queryKey: ['users', 'byOU', activeDN, usersPage, usersPageSize],
    queryFn: () => api.listUsers({ ou: activeDN, page: usersPage, page_size: usersPageSize }),
    enabled: Boolean(activeDN) && canReadUsers,
  });
  const groupsQ = useQuery({
    queryKey: ['groups', 'byOU', activeDN, groupsPage, groupsPageSize],
    queryFn: () => api.listGroups({ ou: activeDN, page: groupsPage, page_size: groupsPageSize }),
    enabled: Boolean(activeDN) && canReadGroups,
  });

  if (!me) return null;
  const canCreate = hasCap(me.policy, 'ous', 'create');
  const canRename = hasCap(me.policy, 'ous', 'rename');
  const canDelete = hasCap(me.policy, 'ous', 'delete');

  const activeTab = tab === 'users' && !canReadUsers && canReadGroups ? 'groups' : tab;
  const usersCount = !canReadUsers ? '—' : usersQ.isLoading ? '…' : usersQ.isError ? '!' : (usersQ.data?.total ?? 0);
  const groupsCount = !canReadGroups ? '—' : groupsQ.isLoading ? '…' : groupsQ.isError ? '!' : (groupsQ.data?.total ?? 0);

  const toggle = (dn: string) => setExpanded((prev) => ({ ...prev, [dn]: !(prev[dn] ?? true) }));

  const handleCreateOU = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await api.createOU(activeDN, createName, createDesc);
      await qc.invalidateQueries({ queryKey: ['ouTree'] });
      setCreateName('');
      setCreateDesc('');
      setMode('idle');
    } catch (e) {
      setError(e instanceof APIError ? e.message : String(e));
    }
  };

  const handleRenameOU = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected) return;
    setError(null);
    try {
      await api.renameOU(selected.id, renameVal);
      await qc.invalidateQueries({ queryKey: ['ouTree'] });
      setSelected(null);
      setUsersPage(1);
      setGroupsPage(1);
      setMode('idle');
    } catch (e) {
      setError(e instanceof APIError ? e.message : String(e));
    }
  };

  const handleDeleteOU = async () => {
    if (!selected) return;
    setError(null);
    try {
      await api.deleteOU(selected.id);
      await qc.invalidateQueries({ queryKey: ['ouTree'] });
      setSelected(null);
      setUsersPage(1);
      setGroupsPage(1);
    } catch (e) {
      setError(e instanceof APIError ? e.message : String(e));
    }
  };

  const renderNode = (node: OUNode, depth = 0) => {
    const isExp = expanded[node.dn] ?? depth < 2;
    const hasChildren = (node.children?.length ?? 0) > 0;
    const isSel = selected?.dn === node.dn;

    return (
      <div key={node.dn}>
        <div
          className={`flex items-center gap-1.5 rounded-lg px-2 py-1.5 text-sm cursor-pointer ${
            isSel ? 'bg-indigo-50 text-indigo-800 font-semibold' : 'text-slate-700 hover:bg-slate-100'
          }`}
          style={{ paddingLeft: `${depth * 16 + 8}px` }}
          onClick={() => {
            setSelected(node);
            setUsersPage(1);
            setGroupsPage(1);
            setMode('idle');
            setError(null);
          }}
        >
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              toggle(node.dn);
            }}
            className="w-4 text-slate-400"
          >
            {hasChildren ? (isExp ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />) : null}
          </button>
          {isExp ? <FolderOpen className="h-4 w-4 text-indigo-500 shrink-0" /> : <Folder className="h-4 w-4 text-slate-400 shrink-0" />}
          <span className="truncate">{node.name}</span>
          {node.is_container && (
            <span className="ml-auto rounded bg-slate-200 px-1.5 py-0.5 text-[10px] text-slate-600">
              {t('ous.containerBadge')}
            </span>
          )}
          {node.protected && !node.is_container && <Shield className="ml-auto h-3 w-3 text-amber-600 shrink-0" />}
        </div>
        {isExp && node.children?.map((c) => renderNode(c, depth + 1))}
      </div>
    );
  };

  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold text-slate-900">{t('ous.title')}</h1>

      {error && (
        <div className="flex items-center gap-2 rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800">
          <AlertCircle className="h-4 w-4 shrink-0" />
          <span className="min-w-0 [overflow-wrap:anywhere]">{error}</span>
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-12">
        {/* Tree Panel */}
        <div className="min-w-0 lg:col-span-5 rounded-xl border border-slate-200 bg-white p-4 shadow-2xs space-y-3">
          {treeQ.isLoading ? (
            <div className="py-8 text-center text-sm text-slate-500">{t('app.loading')}</div>
          ) : (
            <div className="space-y-0.5">{treeQ.data?.tree.map((n) => renderNode(n))}</div>
          )}
        </div>

        {/* Selected OU Details & Objects */}
        <div className="min-w-0 lg:col-span-7 space-y-4">
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0">
                <h2 className="text-lg font-bold text-slate-900 [overflow-wrap:anywhere]">{selected?.name || me.directory.base_dn}</h2>
                <p className="font-mono text-xs text-slate-500">
                  <DnText dn={activeDN} />
                </p>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {canCreate && (
                  <button
                    type="button"
                    onClick={() => setMode(mode === 'create' ? 'idle' : 'create')}
                    className="inline-flex items-center gap-1 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-700"
                  >
                    <FolderPlus className="h-3.5 w-3.5" />
                    {t('ous.createOU')}
                  </button>
                )}
                {selected && !selected.protected && canRename && (
                  <button
                    type="button"
                    onClick={() => {
                      setRenameVal(selected.name);
                      setMode(mode === 'rename' ? 'idle' : 'rename');
                    }}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    <Pencil className="h-3.5 w-3.5" />
                    {t('ous.renameOU')}
                  </button>
                )}
                {selected && !selected.protected && canDelete && (
                  <button
                    type="button"
                    onClick={handleDeleteOU}
                    className="inline-flex items-center gap-1 rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-xs font-medium text-rose-700 hover:bg-rose-100"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    {t('ous.deleteOU')}
                  </button>
                )}
              </div>
            </div>

            {mode === 'create' && (
              <form onSubmit={handleCreateOU} className="rounded-lg border border-indigo-200 bg-indigo-50/40 p-3 space-y-2.5">
                <div className="text-xs font-semibold text-indigo-900">
                  {t('ous.createOU')} (<DnText dn={activeDN} className="font-mono font-normal" />)
                </div>
                <div className="grid gap-2 sm:grid-cols-2">
                  <input
                    type="text"
                    required
                    value={createName}
                    onChange={(e) => setCreateName(e.target.value)}
                    placeholder={t('ous.name')}
                    className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm"
                  />
                  <input
                    type="text"
                    value={createDesc}
                    onChange={(e) => setCreateDesc(e.target.value)}
                    placeholder={t('ous.description')}
                    className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm"
                  />
                </div>
                <div className="flex justify-end gap-2">
                  <button type="button" onClick={() => setMode('idle')} className="rounded px-3 py-1 text-xs text-slate-600">
                    {t('app.cancel')}
                  </button>
                  <button type="submit" className="rounded-lg bg-indigo-600 px-3 py-1 text-xs font-medium text-white">
                    {t('app.create')}
                  </button>
                </div>
              </form>
            )}

            {mode === 'rename' && selected && (
              <form onSubmit={handleRenameOU} className="rounded-lg border border-slate-200 bg-slate-50 p-3 flex gap-2">
                <input
                  type="text"
                  required
                  value={renameVal}
                  onChange={(e) => setRenameVal(e.target.value)}
                  className="flex-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm"
                />
                <button type="submit" className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-medium text-white">
                  {t('app.save')}
                </button>
              </form>
            )}

            <div className="flex gap-2 border-b border-slate-200">
              <button
                type="button"
                onClick={() => setTab('users')}
                className={`border-b-2 px-3 py-2 text-sm font-medium ${
                  activeTab === 'users' ? 'border-indigo-600 text-indigo-600' : 'border-transparent text-slate-500'
                }`}
              >
                {t('ous.usersTab')} ({usersCount})
              </button>
              <button
                type="button"
                onClick={() => setTab('groups')}
                className={`border-b-2 px-3 py-2 text-sm font-medium ${
                  activeTab === 'groups' ? 'border-indigo-600 text-indigo-600' : 'border-transparent text-slate-500'
                }`}
              >
                {t('ous.groupsTab')} ({groupsCount})
              </button>
            </div>

            {activeTab === 'users' ? (
              <div>
                <div className="divide-y divide-slate-100 text-sm">
                  {usersQ.isLoading ? (
                    <p className="py-4 text-slate-400">{t('app.loading')}</p>
                  ) : usersQ.isError ? (
                    <p className="py-4 text-rose-700 [overflow-wrap:anywhere]">
                      {usersQ.error instanceof Error ? usersQ.error.message : String(usersQ.error)}
                    </p>
                  ) : (usersQ.data?.items ?? []).length === 0 ? (
                    <p className="py-4 text-slate-400">{t('app.noData')}</p>
                  ) : (
                    usersQ.data!.items.map((u) => (
                      <div key={u.id} className="flex items-center justify-between py-2">
                        <div>
                          <Link to={`/users/${u.id}`} className="font-mono font-medium text-indigo-600 hover:underline">
                            {u.username}
                          </Link>
                          <span className="ml-2 text-slate-600">{u.display_name}</span>
                        </div>
                        <span className={`text-xs ${u.enabled ? 'text-emerald-600' : 'text-slate-400'}`}>
                          {u.enabled ? t('users.enabled') : t('users.disabled')}
                        </span>
                      </div>
                    ))
                  )}
                </div>
                {usersQ.data && (
                  <Pagination
                    compact
                    page={usersQ.data.page}
                    totalPages={usersQ.data.total_pages}
                    total={usersQ.data.total}
                    pageSize={usersPageSize}
                    onPageChange={setUsersPage}
                    onPageSizeChange={(n) => {
                      setUsersPageSize(n);
                      setUsersPage(1);
                    }}
                  />
                )}
              </div>
            ) : (
              <div>
                <div className="divide-y divide-slate-100 text-sm">
                  {groupsQ.isLoading ? (
                    <p className="py-4 text-slate-400">{t('app.loading')}</p>
                  ) : groupsQ.isError ? (
                    <p className="py-4 text-rose-700 [overflow-wrap:anywhere]">
                      {groupsQ.error instanceof Error ? groupsQ.error.message : String(groupsQ.error)}
                    </p>
                  ) : (groupsQ.data?.items ?? []).length === 0 ? (
                    <p className="py-4 text-slate-400">{t('app.noData')}</p>
                  ) : (
                    groupsQ.data!.items.map((g) => (
                      <div key={g.id} className="flex items-center justify-between py-2">
                        <Link to={`/groups/${g.id}`} className="font-medium text-indigo-600 hover:underline">
                          {g.name}
                        </Link>
                        <span className="font-mono text-xs text-slate-500">{g.member_count} members</span>
                      </div>
                    ))
                  )}
                </div>
                {groupsQ.data && (
                  <Pagination
                    compact
                    page={groupsQ.data.page}
                    totalPages={groupsQ.data.total_pages}
                    total={groupsQ.data.total}
                    pageSize={groupsPageSize}
                    onPageChange={setGroupsPage}
                    onPageSizeChange={(n) => {
                      setGroupsPageSize(n);
                      setGroupsPage(1);
                    }}
                  />
                )}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
