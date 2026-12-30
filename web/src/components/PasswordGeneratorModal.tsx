import { useState, useEffect, useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import { Copy, Check, RefreshCw, Eye, EyeOff, KeyRound, X } from 'lucide-react';

interface Props {
  open: boolean;
  minLength?: number;
  onClose: () => void;
  onApply: (password: string) => void;
}

function generateSecurePassword(len: number, upper: boolean, lower: boolean, digits: boolean, symbols: boolean): string {
  const sets: string[] = [];
  if (upper) sets.push('ABCDEFGHJKLMNPQRSTUVWXYZ');
  if (lower) sets.push('abcdefghijkmnopqrstuvwxyz');
  if (digits) sets.push('23456789');
  if (symbols) sets.push('!@#$%^&*-_=+?');
  if (sets.length === 0) sets.push('abcdefghijkmnopqrstuvwxyz23456789');

  const all = sets.join('');
  const randInt = (max: number) => {
    const arr = new Uint32Array(1);
    crypto.getRandomValues(arr);
    return arr[0] % max;
  };

  const chars: string[] = [];
  // Guarantee at least one character from each selected character class.
  for (const s of sets) {
    chars.push(s[randInt(s.length)]);
  }
  while (chars.length < len) {
    chars.push(all[randInt(all.length)]);
  }
  // Fisher-Yates shuffle
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

export function PasswordGeneratorModal({ open, minLength = 14, onClose, onApply }: Props) {
  const { t } = useTranslation();
  const [length, setLength] = useState(Math.max(16, minLength));
  const [upper, setUpper] = useState(true);
  const [lower, setLower] = useState(true);
  const [digits, setDigits] = useState(true);
  const [symbols, setSymbols] = useState(true);
  const [visible, setVisible] = useState(true);
  const [copied, setCopied] = useState(false);
  const [value, setValue] = useState('');

  const regen = useCallback(() => {
    setValue(generateSecurePassword(length, upper, lower, digits, symbols));
    setCopied(false);
  }, [length, upper, lower, digits, symbols]);

  useEffect(() => {
    if (open) regen();
  }, [open, regen]);

  if (!open) return null;

  const copyToClipboard = async () => {
    await navigator.clipboard.writeText(value);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/60 p-4 backdrop-blur-xs">
      <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 shadow-2xl">
        <div className="mb-4 flex items-center justify-between">
          <div className="flex items-center gap-2 font-semibold text-slate-900">
            <KeyRound className="h-5 w-5 text-indigo-600" />
            <span>{t('pwgen.title')}</span>
          </div>
          <button onClick={onClose} className="rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-600">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mb-3 flex items-center gap-2 rounded-lg border border-slate-300 bg-slate-50 px-3 py-2.5">
          <input
            type={visible ? 'text' : 'password'}
            readOnly
            value={value}
            className="w-full bg-transparent font-mono text-sm text-slate-900 focus:outline-none"
          />
          <button
            type="button"
            onClick={() => setVisible((v) => !v)}
            className="rounded p-1 text-slate-500 hover:bg-slate-200"
            title="Toggle visibility"
          >
            {visible ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
          </button>
          <button
            type="button"
            onClick={copyToClipboard}
            className="rounded p-1 text-slate-500 hover:bg-slate-200"
            title={t('app.copy')}
          >
            {copied ? <Check className="h-4 w-4 text-emerald-600" /> : <Copy className="h-4 w-4" />}
          </button>
        </div>

        <p className="mb-4 text-xs text-amber-700 bg-amber-50 border border-amber-200 rounded-md px-2.5 py-1.5">
          {t('pwgen.oneTimeNotice')}
        </p>

        <div className="mb-4 space-y-3">
          <div>
            <div className="mb-1 flex justify-between text-xs font-medium text-slate-700">
              <span>{t('pwgen.length')}</span>
              <span className="font-mono">{length}</span>
            </div>
            <input
              type="range"
              min={Math.max(8, minLength)}
              max={64}
              value={length}
              onChange={(e) => setLength(Number(e.target.value))}
              className="w-full accent-indigo-600"
            />
          </div>

          <div className="grid grid-cols-2 gap-2 text-sm text-slate-700">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={upper} onChange={(e) => setUpper(e.target.checked)} className="accent-indigo-600" />
              <span>{t('pwgen.uppercase')}</span>
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={lower} onChange={(e) => setLower(e.target.checked)} className="accent-indigo-600" />
              <span>{t('pwgen.lowercase')}</span>
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={digits} onChange={(e) => setDigits(e.target.checked)} className="accent-indigo-600" />
              <span>{t('pwgen.digits')}</span>
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={symbols} onChange={(e) => setSymbols(e.target.checked)} className="accent-indigo-600" />
              <span>{t('pwgen.symbols')}</span>
            </label>
          </div>
        </div>

        <div className="flex items-center justify-between gap-2 pt-2">
          <button
            type="button"
            onClick={regen}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className="h-4 w-4" />
            {t('pwgen.regenerate')}
          </button>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-300 px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
            >
              {t('app.cancel')}
            </button>
            <button
              type="button"
              onClick={() => {
                onApply(value);
                onClose();
              }}
              className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700"
            >
              {t('pwgen.usePassword')}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
