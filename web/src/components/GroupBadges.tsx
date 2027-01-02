import { useTranslation } from 'react-i18next';
import { ADGroupCategory, ADGroupScope } from '../api/client';

interface GroupBadgesProps {
  category?: ADGroupCategory;
  scope?: ADGroupScope;
  fallbackKind?: string;
  compact?: boolean;
}

export function GroupBadges({ category, scope, fallbackKind, compact = false }: GroupBadgesProps) {
  const { t } = useTranslation();

  if (!category && !scope) {
    if (!fallbackKind) return null;
    return (
      <span className="rounded bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-700">
        {fallbackKind}
      </span>
    );
  }

  const sizeClass = compact ? 'px-1.5 py-0.5 text-[10px]' : 'px-2 py-0.5 text-[11px]';

  const categoryLabel =
    category === 'security'
      ? t('groups.categorySecurity')
      : category === 'distribution'
        ? t('groups.categoryDistribution')
        : '';

  const scopeLabel =
    scope === 'global'
      ? t('groups.scopeGlobal')
      : scope === 'domain_local'
        ? t('groups.scopeDomainLocal')
        : scope === 'universal'
          ? t('groups.scopeUniversal')
          : scope === 'builtin_local'
            ? t('groups.scopeBuiltinLocal')
            : '';

  const categoryClasses =
    category === 'security'
      ? 'border-indigo-200 bg-indigo-50 text-indigo-700'
      : 'border-sky-200 bg-sky-50 text-sky-700';

  const scopeClasses =
    scope === 'universal'
      ? 'border-violet-200 bg-violet-50 text-violet-700'
      : scope === 'domain_local'
        ? 'border-teal-200 bg-teal-50 text-teal-700'
        : scope === 'builtin_local'
          ? 'border-amber-200 bg-amber-50 text-amber-800'
          : 'border-slate-200 bg-slate-100 text-slate-700';

  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      {categoryLabel && (
        <span className={`inline-flex items-center rounded-full border font-medium ${sizeClass} ${categoryClasses}`}>
          {categoryLabel}
        </span>
      )}
      {scopeLabel && (
        <span className={`inline-flex items-center rounded-full border font-medium ${sizeClass} ${scopeClasses}`}>
          {scopeLabel}
        </span>
      )}
    </span>
  );
}
