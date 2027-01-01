import { useState, useEffect } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import yaml from 'js-yaml';
import { Copy, Check, Download, Plus, Trash2, CheckCircle2, AlertCircle, ShieldCheck } from 'lucide-react';
import { api, RoleDefinition } from '../api/client';
import { DnText } from '../components/DnText';

const USER_CAPS = ['read', 'create', 'update', 'reset_password', 'unlock', 'disable', 'delete', 'move', 'manage_groups'];
const GROUP_CAPS = ['read', 'create', 'update', 'delete', 'move', 'manage_members'];
const OU_CAPS = ['read', 'create', 'rename', 'delete'];
const RBAC_CAPS = ['read', 'export'];

function splitList(val: string): string[] {
  return val
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function splitLinesRaw(val: string): string[] {
  if (val === '') return [];
  return val.split(/\r?\n/);
}

function cleanList(items: string[] | undefined): string[] {
  return (items ?? []).map((s) => s.trim()).filter(Boolean);
}

function sanitizeRoles(roles: RoleDefinition[]): RoleDefinition[] {
  return roles.map((r) => ({
    ...r,
    match_groups: cleanList(r.match_groups),
    scope: {
      ...r.scope,
      allowed_ous: cleanList(r.scope.allowed_ous),
      allowed_groups: cleanList(r.scope.allowed_groups),
      denied_groups: cleanList(r.scope.denied_groups),
    },
    fields: {
      ...r.fields,
      users: {
        ...r.fields.users,
        visible: cleanList(r.fields.users.visible),
        editable: cleanList(r.fields.users.editable),
      },
    },
  }));
}

function formatHelmValues(rolesYaml: string): string {
  const body = rolesYaml
    .trimEnd()
    .split('\n')
    .map((l) => (l === '' ? '' : `  ${l}`))
    .join('\n');
  return `rolesYAML: |\n${body}\n`;
}

function formatConfigMap(rolesYaml: string): string {
  const body = rolesYaml
    .trimEnd()
    .split('\n')
    .map((l) => (l === '' ? '' : `    ${l}`))
    .join('\n');
  return `apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ldapforge-roles\ndata:\n  roles.yaml: |\n${body}\n`;
}

export function RolesPage() {
  const { t } = useTranslation();
  const [tab, setTab] = useState<'matrix' | 'builder'>('matrix');
  const [exportFormat, setExportFormat] = useState<'raw' | 'helm' | 'configmap'>('raw');
  const [draftRoles, setDraftRoles] = useState<RoleDefinition[]>([]);
  const [validation, setValidation] = useState<{
    valid: boolean;
    error?: string;
    yaml?: string;
    helm_values_yaml?: string;
    configmap_yaml?: string;
  } | null>(null);
  const [copied, setCopied] = useState(false);

  const matrixQ = useQuery({
    queryKey: ['rbacMatrix'],
    queryFn: api.rbacMatrix,
  });

  useEffect(() => {
    if (matrixQ.data?.roles && draftRoles.length === 0) {
      setDraftRoles(structuredClone(matrixQ.data.roles));
    }
  }, [matrixQ.data, draftRoles.length]);

  const sanitizedRoles = sanitizeRoles(draftRoles);
  const previewYaml = yaml.dump({ roles: sanitizedRoles }, { indent: 2, lineWidth: 120 });

  const updateRole = (idx: number, patch: Partial<RoleDefinition>) => {
    setDraftRoles((prev) => prev.map((r, i) => (i === idx ? { ...r, ...patch } : r)));
    setValidation(null);
  };

  const toggleCap = (idx: number, res: 'users' | 'groups' | 'ous' | 'rbac', action: string) => {
    setDraftRoles((prev) =>
      prev.map((r, i) => {
        if (i !== idx) return r;
        const cur = r.capabilities[res] ?? [];
        const next = cur.includes(action) ? cur.filter((a) => a !== action) : [...cur, action];
        return { ...r, capabilities: { ...r.capabilities, [res]: next } };
      }),
    );
    setValidation(null);
  };

  const addRole = () => {
    setDraftRoles((prev) => [
      ...prev,
      {
        name: `operator-${prev.length + 1}`,
        display_name: 'Custom Operator',
        match_groups: ['HR-Operators'],
        ui_mode: 'operator',
        capabilities: { users: ['read', 'create', 'update', 'manage_groups'], groups: ['read'], ous: [], rbac: [] },
        scope: {
          allowed_ous: ['OU=Employees,DC=lab,DC=local'],
          default_user_ou: 'OU=Employees,DC=lab,DC=local',
          allowed_groups: ['All-Staff'],
          denied_groups: ['Domain Admins', 'Enterprise Admins'],
        },
        fields: {
          users: {
            visible: ['username', 'displayName', 'givenName', 'sn', 'mail', 'department'],
            editable: ['displayName', 'givenName', 'sn', 'mail', 'department'],
            required: ['username', 'givenName', 'sn', 'mail'],
          },
        },
      },
    ]);
    setValidation(null);
  };

  const handleValidate = async () => {
    try {
      const res = await api.rbacValidate({ roles: sanitizeRoles(draftRoles) });
      setValidation(res);
    } catch (err) {
      setValidation({
        valid: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  };

  const activeYamlText = (() => {
    if (tab === 'matrix') {
      const raw = matrixQ.data?.yaml ?? '';
      if (exportFormat === 'raw') return raw;
      if (exportFormat === 'helm') return matrixQ.data?.helm_values_yaml ?? (raw ? formatHelmValues(raw) : '');
      return matrixQ.data?.configmap_yaml ?? (raw ? formatConfigMap(raw) : '');
    }
    const raw = validation?.yaml ?? previewYaml;
    if (exportFormat === 'raw') return raw;
    if (exportFormat === 'helm') return validation?.helm_values_yaml ?? formatHelmValues(raw);
    return validation?.configmap_yaml ?? formatConfigMap(raw);
  })();

  const copyYAML = async () => {
    await navigator.clipboard.writeText(activeYamlText);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const downloadYAML = () => {
    const blob = new Blob([activeYamlText], { type: 'text/yaml' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download =
      exportFormat === 'raw'
        ? 'roles.yaml'
        : exportFormat === 'helm'
        ? 'roles-values.yaml'
        : 'ldapforge-roles-configmap.yaml';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-slate-900">{t('roles.title')}</h1>
        <p className="mt-1 text-sm text-slate-500">{t('roles.subtitle')}</p>
      </div>

      <div className="flex gap-2 border-b border-slate-200">
        <button
          type="button"
          onClick={() => setTab('matrix')}
          className={`border-b-2 px-4 py-2 text-sm font-semibold ${
            tab === 'matrix' ? 'border-indigo-600 text-indigo-600' : 'border-transparent text-slate-500'
          }`}
        >
          {t('roles.matrixTab')}
        </button>
        <button
          type="button"
          onClick={() => setTab('builder')}
          className={`border-b-2 px-4 py-2 text-sm font-semibold ${
            tab === 'builder' ? 'border-indigo-600 text-indigo-600' : 'border-transparent text-slate-500'
          }`}
        >
          {t('roles.builderTab')}
        </button>
      </div>

      {tab === 'matrix' ? (
        <div className="space-y-6">
          <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white shadow-2xs">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="px-4 py-3">{t('roles.roleName')}</th>
                  <th className="px-4 py-3">Match Groups</th>
                  <th className="px-4 py-3">{t('roles.uiMode')}</th>
                  <th className="px-4 py-3">{t('roles.capabilities')}</th>
                  <th className="px-4 py-3">OU / Group Scope</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {(matrixQ.data?.roles ?? []).map((r) => (
                  <tr key={r.name}>
                    <td className="px-4 py-3 align-top">
                      <div className="font-semibold text-slate-900">{r.display_name || r.name}</div>
                      <div className="font-mono text-xs text-slate-500">{r.name}</div>
                    </td>
                    <td className="px-4 py-3 align-top">
                      <div className="flex flex-col items-start gap-1">
                        {r.match_groups.map((g) => (
                          <span key={g} className="rounded bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-700">
                            {g.includes('=') ? <DnText dn={g} /> : g}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-4 py-3 align-top">
                      <span
                        className={`rounded-full px-2.5 py-0.5 font-mono text-xs font-medium ${
                          r.ui_mode === 'tree' ? 'bg-indigo-50 text-indigo-700' : 'bg-emerald-50 text-emerald-700'
                        }`}
                      >
                        {r.ui_mode}
                      </span>
                    </td>
                    <td className="px-4 py-3 align-top text-xs space-y-1 font-mono text-slate-700">
                      <div>users: [{r.capabilities.users.join(', ')}]</div>
                      <div>groups: [{r.capabilities.groups.join(', ')}]</div>
                      <div>ous: [{r.capabilities.ous.join(', ')}]</div>
                    </td>
                    <td className="px-4 py-3 align-top text-xs space-y-2 font-mono text-slate-600">
                      <div>
                        <div className="font-sans text-[11px] font-medium text-slate-400">OUs</div>
                        <div className="space-y-0.5">
                          {r.scope.allowed_ous.map((ou) => (
                            <div key={ou}>{ou.includes('=') ? <DnText dn={ou} /> : ou}</div>
                          ))}
                        </div>
                      </div>
                      <div>
                        <div className="font-sans text-[11px] font-medium text-slate-400">Groups+</div>
                        {r.scope.allowed_groups.length === 0 ? (
                          <div>none</div>
                        ) : (
                          <div className="space-y-0.5">
                            {r.scope.allowed_groups.map((g) => (
                              <div key={g}>{g.includes('=') ? <DnText dn={g} /> : g}</div>
                            ))}
                          </div>
                        )}
                      </div>
                      {(r.scope.denied_groups?.length ?? 0) > 0 && (
                        <div className="text-rose-700">
                          <div className="font-sans text-[11px] font-medium text-rose-500">Groups-</div>
                          <div className="space-y-0.5">
                            {r.scope.denied_groups!.map((g) => (
                              <div key={g}>{g.includes('=') ? <DnText dn={g} /> : g}</div>
                            ))}
                          </div>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        <div className="space-y-4">
          {draftRoles.map((role, idx) => (
            <div key={idx} className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs space-y-4">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2 font-semibold text-slate-900">
                  <ShieldCheck className="h-4 w-4 text-indigo-600" />
                  <span>{role.display_name || role.name}</span>
                </div>
                {draftRoles.length > 1 && (
                  <button
                    type="button"
                    onClick={() => setDraftRoles((prev) => prev.filter((_, i) => i !== idx))}
                    className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs text-rose-600 hover:bg-rose-50"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    {t('roles.removeRole')}
                  </button>
                )}
              </div>

              <div className="grid gap-3 sm:grid-cols-3">
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">{t('roles.roleName')}</label>
                  <input
                    type="text"
                    value={role.name}
                    onChange={(e) => updateRole(idx, { name: e.target.value })}
                    className="w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-sm"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">{t('roles.displayName')}</label>
                  <input
                    type="text"
                    value={role.display_name}
                    onChange={(e) => updateRole(idx, { display_name: e.target.value })}
                    className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">{t('roles.uiMode')}</label>
                  <select
                    value={role.ui_mode}
                    onChange={(e) => updateRole(idx, { ui_mode: e.target.value as 'tree' | 'operator' })}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-sm"
                  >
                    <option value="tree">tree (Admin / Full)</option>
                    <option value="operator">operator (Simplified Form)</option>
                  </select>
                </div>
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">{t('roles.matchGroups')}</label>
                  <textarea
                    rows={3}
                    value={role.match_groups.join('\n')}
                    onChange={(e) => updateRole(idx, { match_groups: splitLinesRaw(e.target.value) })}
                    className="w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-xs"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">{t('roles.allowedOUs')}</label>
                  <textarea
                    rows={3}
                    value={role.scope.allowed_ous.join('\n')}
                    onChange={(e) => updateRole(idx, { scope: { ...role.scope, allowed_ous: splitLinesRaw(e.target.value) } })}
                    className="w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-xs"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">{t('roles.allowedGroups')}</label>
                  <textarea
                    rows={3}
                    value={role.scope.allowed_groups.join('\n')}
                    onChange={(e) => updateRole(idx, { scope: { ...role.scope, allowed_groups: splitLinesRaw(e.target.value) } })}
                    className="w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-xs"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">{t('roles.deniedGroups')}</label>
                  <textarea
                    rows={3}
                    value={(role.scope.denied_groups ?? []).join('\n')}
                    onChange={(e) => updateRole(idx, { scope: { ...role.scope, denied_groups: splitLinesRaw(e.target.value) } })}
                    className="w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-xs"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">{t('roles.visibleFields')}</label>
                  <input
                    type="text"
                    value={role.fields.users.visible.join(', ')}
                    onChange={(e) =>
                      updateRole(idx, { fields: { users: { ...role.fields.users, visible: splitList(e.target.value) } } })
                    }
                    className="w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-xs"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">{t('roles.editableFields')}</label>
                  <input
                    type="text"
                    value={role.fields.users.editable.join(', ')}
                    onChange={(e) =>
                      updateRole(idx, { fields: { users: { ...role.fields.users, editable: splitList(e.target.value) } } })
                    }
                    className="w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-xs"
                  />
                </div>
              </div>

              {/* Capability Checkboxes */}
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4 border-t border-slate-100 pt-3 text-xs">
                {(
                  [
                    ['users', USER_CAPS],
                    ['groups', GROUP_CAPS],
                    ['ous', OU_CAPS],
                    ['rbac', RBAC_CAPS],
                  ] as const
                ).map(([res, list]) => (
                  <div key={res}>
                    <div className="mb-1.5 font-semibold uppercase text-slate-500">{res}</div>
                    <div className="space-y-1">
                      {list.map((act) => (
                        <label key={act} className="flex items-center gap-1.5 text-slate-700">
                          <input
                            type="checkbox"
                            checked={role.capabilities[res].includes(act)}
                            onChange={() => toggleCap(idx, res, act)}
                            className="accent-indigo-600"
                          />
                          <span className="font-mono">{act}</span>
                        </label>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ))}

          <div className="flex flex-wrap gap-3">
            <button
              type="button"
              onClick={addRole}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
            >
              <Plus className="h-4 w-4" />
              {t('roles.addRole')}
            </button>
            <button
              type="button"
              onClick={handleValidate}
              className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700"
            >
              {t('roles.validateBtn')}
            </button>
          </div>

          {validation && (
            <div
              className={`flex items-start gap-2 rounded-lg border px-4 py-3 text-sm ${
                validation.valid
                  ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                  : 'border-rose-200 bg-rose-50 text-rose-800'
              }`}
            >
              {validation.valid ? <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" /> : <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />}
              {validation.valid ? (
                <div className="space-y-1 text-xs">
                  <div className="font-semibold">{t('roles.validSuccess')}</div>
                  <p className="text-emerald-700 leading-relaxed">{t('roles.deployHint')}</p>
                </div>
              ) : (
                <pre className="whitespace-pre-wrap font-sans text-xs">{validation.error}</pre>
              )}
            </div>
          )}
        </div>
      )}

      {/* YAML Export Panel */}
      <section className="rounded-xl border border-slate-200 bg-slate-900 text-slate-100 overflow-hidden shadow-2xs">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-2.5">
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => setExportFormat('raw')}
              className={`rounded px-2.5 py-1 text-xs font-medium ${
                exportFormat === 'raw' ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              {t('roles.rawRolesYaml')}
            </button>
            <button
              type="button"
              onClick={() => setExportFormat('helm')}
              className={`rounded px-2.5 py-1 text-xs font-medium ${
                exportFormat === 'helm' ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              {t('roles.helmValues')}
            </button>
            <button
              type="button"
              onClick={() => setExportFormat('configmap')}
              className={`rounded px-2.5 py-1 text-xs font-medium ${
                exportFormat === 'configmap' ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              {t('roles.k8sConfigMap')}
            </button>
          </div>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={copyYAML}
              className="inline-flex items-center gap-1 rounded bg-slate-800 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-700"
            >
              {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
              {copied ? t('app.copied') : t('app.copy')}
            </button>
            <button
              type="button"
              onClick={downloadYAML}
              className="inline-flex items-center gap-1 rounded bg-slate-800 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-700"
            >
              <Download className="h-3.5 w-3.5" />
              {t('roles.downloadYaml')}
            </button>
          </div>
        </div>
        <pre className="max-h-96 overflow-auto p-4 font-mono text-xs leading-relaxed text-slate-200">
          {activeYamlText}
        </pre>
      </section>
    </div>
  );
}
