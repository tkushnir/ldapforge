import { useState, useEffect } from 'react';

interface Props {
  name?: string;
  username?: string;
  src?: string | null;
  size?: 'sm' | 'md' | 'lg';
  className?: string;
}

const SIZE_CLASSES: Record<NonNullable<Props['size']>, string> = {
  sm: 'h-8 w-8 text-xs',
  md: 'h-10 w-10 text-sm',
  lg: 'h-16 w-16 text-lg',
};

const PALETTE = [
  'bg-indigo-100 text-indigo-700 border-indigo-200',
  'bg-emerald-100 text-emerald-700 border-emerald-200',
  'bg-violet-100 text-violet-700 border-violet-200',
  'bg-sky-100 text-sky-700 border-sky-200',
  'bg-amber-100 text-amber-800 border-amber-200',
  'bg-rose-100 text-rose-700 border-rose-200',
];

function getInitials(name?: string, username?: string): string {
  const clean = (name || '').trim();
  if (clean) {
    const parts = clean.split(/\s+/).filter(Boolean);
    if (parts.length >= 2) {
      return (parts[0][0] + parts[1][0]).toUpperCase();
    }
    return clean.slice(0, 2).toUpperCase();
  }
  const u = (username || '').trim();
  return u ? u.slice(0, 2).toUpperCase() : '?';
}

function colorForSeed(seed: string): string {
  let hash = 0;
  for (let i = 0; i < seed.length; i++) {
    hash = (hash * 31 + seed.charCodeAt(i)) | 0;
  }
  return PALETTE[Math.abs(hash) % PALETTE.length];
}

export function UserAvatar({ name, username, src, size = 'md', className = '' }: Props) {
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    setFailed(false);
  }, [src]);

  const sizeClass = SIZE_CLASSES[size];
  const label = (name || username || 'User').trim();

  if (src && !failed) {
    return (
      <div
        className={`relative shrink-0 overflow-hidden rounded-full border border-slate-200 bg-slate-100 ${sizeClass} ${className}`.trim()}
      >
        <img
          src={src}
          alt={label}
          onError={() => setFailed(true)}
          className="h-full w-full object-cover"
        />
      </div>
    );
  }

  const initials = getInitials(name, username);
  const tone = colorForSeed((username || name || 'u').toLowerCase());

  return (
    <div
      aria-label={label}
      className={`inline-flex shrink-0 select-none items-center justify-center rounded-full border font-semibold ${sizeClass} ${tone} ${className}`.trim()}
    >
      {initials}
    </div>
  );
}
