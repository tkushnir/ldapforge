import { Fragment } from 'react';

interface Props {
  dn: string;
  className?: string;
}

function splitRDNs(dn: string): string[] {
  const parts: string[] = [];
  let current = '';
  let escaped = false;
  for (const ch of dn) {
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      current += ch;
      escaped = true;
      continue;
    }
    if (ch === ',') {
      parts.push(current);
      current = '';
      continue;
    }
    current += ch;
  }
  parts.push(current);
  return parts;
}

export function DnText({ dn, className = '' }: Props) {
  const parts = splitRDNs(dn);
  return (
    <span className={`[overflow-wrap:anywhere] ${className}`.trim()} title={dn}>
      {parts.map((part, idx) => (
        <Fragment key={idx}>
          {part}
          {idx < parts.length - 1 && (
            <>
              ,<wbr />
            </>
          )}
        </Fragment>
      ))}
    </span>
  );
}
