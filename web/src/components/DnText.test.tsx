import { describe, it, expect } from 'vitest';
import { render } from '@testing-library/react';
import { DnText } from './DnText';

describe('DnText', () => {
  it('inserts <wbr> only after unescaped RDN commas and preserves escaped commas', () => {
    const dn = 'CN=Smith\\, Alice,OU=Employees,DC=lab,DC=local';
    const { container } = render(<DnText dn={dn} className="font-mono" />);
    const span = container.querySelector('span');
    expect(span).not.toBeNull();
    expect(span).toHaveAttribute('title', dn);
    expect(span).toHaveClass('[overflow-wrap:anywhere]', 'font-mono');
    expect(span?.textContent).toBe(dn);
    // 3 unescaped commas -> 3 <wbr> break opportunities (escaped comma inside CN is not split).
    expect(container.querySelectorAll('wbr')).toHaveLength(3);
  });

  it('renders single-segment values without <wbr>', () => {
    const { container } = render(<DnText dn="DC=local" />);
    expect(container.querySelectorAll('wbr')).toHaveLength(0);
    expect(container.textContent).toBe('DC=local');
  });
});
