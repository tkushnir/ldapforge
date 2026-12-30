import { useState, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { AlertTriangle, X } from 'lucide-react';

interface Props {
  open: boolean;
  title: string;
  warning?: string;
  prompt: string;
  expectedName: string;
  isSubmitting?: boolean;
  onClose: () => void;
  onConfirm: (typedName: string) => void;
}

export function ConfirmDeleteModal({
  open,
  title,
  warning,
  prompt,
  expectedName,
  isSubmitting,
  onClose,
  onConfirm,
}: Props) {
  const { t } = useTranslation();
  const [typed, setTyped] = useState('');

  useEffect(() => {
    if (open) setTyped('');
  }, [open]);

  if (!open) return null;

  const matches = typed.trim().toLowerCase() === expectedName.trim().toLowerCase();

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/60 p-4 backdrop-blur-xs">
      <div className="w-full max-w-md rounded-xl border border-rose-200 bg-white p-6 shadow-2xl">
        <div className="mb-3 flex items-start justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2 font-semibold text-rose-700">
            <AlertTriangle className="h-5 w-5 shrink-0" />
            <span className="min-w-0 [overflow-wrap:anywhere]">{title}</span>
          </div>
          <button onClick={onClose} className="shrink-0 rounded p-1 text-slate-400 hover:bg-slate-100">
            <X className="h-4 w-4" />
          </button>
        </div>

        {warning && (
          <div className="mb-4 rounded-lg border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800 [overflow-wrap:anywhere]">
            {warning}
          </div>
        )}

        <p className="mb-2 text-sm text-slate-700 [overflow-wrap:anywhere]">{prompt}</p>
        <input
          type="text"
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
          placeholder={expectedName}
          className="mb-4 w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm focus:border-rose-500 focus:outline-none focus:ring-2 focus:ring-rose-200"
          autoFocus
        />

        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-300 px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
          >
            {t('app.cancel')}
          </button>
          <button
            type="button"
            disabled={!matches || isSubmitting}
            onClick={() => onConfirm(typed)}
            className="rounded-lg bg-rose-600 px-4 py-2 text-sm font-medium text-white hover:bg-rose-700 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {t('app.delete')}
          </button>
        </div>
      </div>
    </div>
  );
}
