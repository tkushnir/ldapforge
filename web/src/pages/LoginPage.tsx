import React, { useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Lock, Shield, Languages, AlertCircle } from 'lucide-react';
import { api, APIError } from '../api/client';

export function LoginPage() {
  const { t, i18n } = useTranslation();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [searchParams] = useSearchParams();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(() => {
    const qErr = searchParams.get('error');
    if (!qErr) return null;
    const key = `login.errors.${qErr}`;
    const translated = i18n.exists(key) ? i18n.t(key) : qErr;
    return translated;
  });

  const { data: authCfg, isLoading } = useQuery({
    queryKey: ['authConfig'],
    queryFn: api.authConfig,
  });

  const toggleLang = () => {
    const next = i18n.language === 'ru' ? 'en' : 'ru';
    void i18n.changeLanguage(next);
    window.localStorage.setItem('ldapforge_lang', next);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSubmitting(true);
    try {
      const me = await api.login(username, password);
      qc.setQueryData(['me'], me);
      navigate('/', { replace: true });
    } catch (err) {
      if (err instanceof APIError) {
        const key = `login.errors.${err.code}`;
        setErrorMsg(i18n.exists(key) ? t(key) : err.message);
      } else {
        setErrorMsg('Login failed');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-slate-900 p-4">
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-white p-8 shadow-2xl">
        <div className="mb-6 flex items-start justify-between">
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-indigo-600 text-lg font-bold text-white shadow-sm">
              LF
            </div>
            <div>
              <h1 className="text-xl font-bold text-slate-900">{t('login.title')}</h1>
              <p className="text-xs text-slate-500">{t('login.subtitle')}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={toggleLang}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2 py-1 text-xs font-medium text-slate-600 hover:bg-slate-50"
          >
            <Languages className="h-3.5 w-3.5" />
            {i18n.language.toUpperCase()}
          </button>
        </div>

        {errorMsg && (
          <div className="mb-4 flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2.5 text-sm text-rose-800">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
            <span>{errorMsg}</span>
          </div>
        )}

        {isLoading ? (
          <div className="py-8 text-center text-sm text-slate-500">{t('app.loading')}</div>
        ) : (
          <div className="space-y-4">
            {authCfg?.oidc_enabled && (
              <a
                href="/api/v1/auth/oidc/login"
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-semibold text-white hover:bg-slate-800 transition-colors"
              >
                <Shield className="h-4 w-4 text-indigo-400" />
                <span>{t('login.ssoButton', { provider: authCfg.oidc_display_name || 'OIDC' })}</span>
              </a>
            )}

            {authCfg?.oidc_enabled && authCfg?.ldap_enabled && (
              <div className="relative flex items-center py-1">
                <div className="flex-grow border-t border-slate-200" />
                <span className="mx-3 shrink text-xs text-slate-400">{t('login.orDivider')}</span>
                <div className="flex-grow border-t border-slate-200" />
              </div>
            )}

            {authCfg?.ldap_enabled && (
              <form onSubmit={handleSubmit} className="space-y-4">
                <div>
                  <label className="mb-1 block text-xs font-semibold uppercase tracking-wide text-slate-600">
                    {t('login.username')}
                  </label>
                  <input
                    type="text"
                    required
                    autoComplete="username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder={t('login.usernamePlaceholder')}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-100"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-semibold uppercase tracking-wide text-slate-600">
                    {t('login.password')}
                  </label>
                  <input
                    type="password"
                    required
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-100"
                  />
                </div>
                <button
                  type="submit"
                  disabled={submitting}
                  className="flex w-full items-center justify-center gap-2 rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
                >
                  <Lock className="h-4 w-4" />
                  <span>{submitting ? t('login.signingIn') : t('login.submit')}</span>
                </button>
              </form>
            )}
          </div>
        )}

        {authCfg && (
          <div className="mt-6 flex items-center justify-between border-t border-slate-100 pt-4 text-[11px] text-slate-400 font-mono">
            <span>driver: {authCfg.driver}</span>
            <span>v{authCfg.version}</span>
          </div>
        )}
      </div>
    </div>
  );
}
