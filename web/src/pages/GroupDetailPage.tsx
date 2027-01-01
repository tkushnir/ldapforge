import React, { useState, useEffect } from 'react';
import { useParams, useNavigate, Link } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { ArrowLeft, Shield, Trash2, UserPlus, X, CheckCircle2, AlertCircle } from 'lucide-react';
import { api, APIError, hasCap } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { ConfirmDeleteModal } from '../components/ConfirmDeleteModal';
import { DnText } from '../components/DnText';

export function GroupDetailPage() {
  const { id = '' } = useParams();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { t } = useTranslation();
  const { me } = useAuth();

  const groupQ = useQuery({
    queryKey: ['group', id],
    queryFn: () => api.getGroup(id),
    enabled: Boolean(id),
  });

  const [userSearch, setUserSearch] = useState('');
  const usersQ = useQuery({
    queryKey: ['users', 'picker', userSearch],
    queryFn: () => api.listUsers({ search: userSearch, page_size: 20 }),
    enabled: Boolean(groupQ.data?.can_manage_members),
  });

  const [description, setDescription] = useState('');
  const [gidNumber, setGidNumber] = useState('');
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const g = groupQ.data;
  useEffect(() => {
    if (!g) return;
    setDescription(g.description || '');
    setGidNumber(g.gid_number != null ? String(g.gid_number) : '');
  }, [g]);

  if (!me) return null;
  if (groupQ.isLoading) return <div className="py-12 text-center text-slate-500">{t('app.loading')}</div>;
  if (groupQ.error || !g) {
    return <div className="rounded-xl border border-rose-200 bg-rose-50 p-6 text-rose-800">Group not found</div>;
  }

  const canUpdate = g.can_update ?? (hasCap(me.policy, 'groups', 'update') && !g.protected);
  const canDelete = g.can_delete ?? (hasCap(me.policy, 'groups', 'delete') && !g.protected);
  const canManage = Boolean(g.can_manage_members);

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
    const payload: Record<string, unknown> = { description };
    if (gidNumber) payload.gid_number = Number(gidNumber);
    await run(() => api.updateGroup(id, payload).then(() => undefined), t('app.save'));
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

  const existingMemberDNs = new Set((g.members ?? []).map((m) => m.dn.toLowerCase()));
  const candidates = (usersQ.data?.items ?? []).filter((u) => !existingMemberDNs.has(u.dn.toLowerCase()));

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div className="flex items-start justify-between gap-4">
        <div className="flex min-w-0 items-start gap-3">
          <Link to="/groups" className="mt-1 shrink-0 rounded-lg border border-slate-200 bg-white p-2 text-slate-600 hover:bg-slate-50">
            <ArrowLeft className="h-4 w-4" />
          </Link>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-2xl font-bold text-slate-900">{g.name}</h1>
              <span className="rounded bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-700">{g.kind}</span>
              {g.protected && (
                <span className="inline-flex items-center gap-1 rounded-full bg-amber-50 px-2.5 py-0.5 text-xs font-medium text-amber-800 border border-amber-200">
                  <Shield className="h-3 w-3" /> {t('users.protected')}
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

      {/* Group metadata */}
      <form onSubmit={handleSave} className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs space-y-4">
        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700">{t('groups.description')}</label>
            <input
              type="text"
              disabled={!canUpdate}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-50 disabled:text-slate-500"
            />
          </div>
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
        <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500">
          {t('groups.members')} ({g.member_count})
        </h2>

        {canManage && (
          <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 space-y-2">
            <input
              type="text"
              value={userSearch}
              onChange={(e) => setUserSearch(e.target.value)}
              placeholder={t('groups.searchUserPlaceholder')}
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm"
            />
            {candidates.length > 0 && (
              <div className="flex flex-wrap gap-1.5 max-h-32 overflow-y-auto pt-1">
                {candidates.slice(0, 12).map((u) => (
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
          </div>
        )}

        <div className="divide-y divide-slate-100">
          {(g.members ?? []).length === 0 ? (
            <p className="py-4 text-sm text-slate-400">{t('app.noData')}</p>
          ) : (
            g.members!.map((m) => (
              <div key={m.dn || m.username} className="flex items-center justify-between py-2.5 text-sm">
                <div>
                  {m.id ? (
                    <Link to={`/users/${m.id}`} className="font-mono font-medium text-indigo-600 hover:underline">
                      {m.username}
                    </Link>
                  ) : (
                    <span className="font-mono font-medium text-slate-800">{m.username}</span>
                  )}
                  <span className="ml-2 text-slate-600">{m.display_name}</span>
                  {m.email && <span className="ml-2 text-xs text-slate-400">{m.email}</span>}
                </div>
                {canManage && m.id && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => run(() => api.removeGroupMember(id, m.id).then(() => undefined), t('groups.removeMember'))}
                    className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs text-slate-500 hover:bg-rose-50 hover:text-rose-700"
                  >
                    <X className="h-3.5 w-3.5" />
                    {t('groups.removeMember')}
                  </button>
                )}
              </div>
            ))
          )}
        </div>
      </section>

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
