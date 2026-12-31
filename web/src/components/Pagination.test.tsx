import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Pagination } from './Pagination';

describe('Pagination', () => {
  it('renders nothing when total is zero or fits on a single minimum-size page', () => {
    const { container, rerender } = render(
      <Pagination page={1} totalPages={1} total={0} pageSize={25} onPageChange={vi.fn()} />,
    );
    expect(container.firstChild).toBeNull();

    rerender(
      <Pagination page={1} totalPages={1} total={10} pageSize={25} onPageChange={vi.fn()} onPageSizeChange={vi.fn()} />,
    );
    expect(container.firstChild).toBeNull();
  });

  it('renders page numbers with ellipses and handles navigation and page size changes', async () => {
    const user = userEvent.setup();
    const onPageChange = vi.fn();
    const onPageSizeChange = vi.fn();

    render(
      <Pagination
        page={6}
        totalPages={12}
        total={300}
        pageSize={25}
        onPageChange={onPageChange}
        onPageSizeChange={onPageSizeChange}
      />,
    );

    expect(screen.getByText('Page 6 of 12 (300)')).toBeInTheDocument();
    expect(screen.getAllByText('…')).toHaveLength(2);
    expect(screen.getByRole('button', { name: '6' })).toHaveAttribute('aria-current', 'page');

    await user.click(screen.getByRole('button', { name: /Previous/i }));
    expect(onPageChange).toHaveBeenCalledWith(5);

    await user.click(screen.getByRole('button', { name: /Next/i }));
    expect(onPageChange).toHaveBeenCalledWith(7);

    await user.click(screen.getByRole('button', { name: '12' }));
    expect(onPageChange).toHaveBeenCalledWith(12);

    await user.selectOptions(screen.getByRole('combobox'), '50');
    expect(onPageSizeChange).toHaveBeenCalledWith(50);
  });

  it('disables Previous on first page and Next on last page', () => {
    const { rerender } = render(
      <Pagination page={1} totalPages={3} total={75} pageSize={25} onPageChange={vi.fn()} />,
    );
    expect(screen.getByRole('button', { name: /Previous/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /Next/i })).toBeEnabled();

    rerender(<Pagination page={3} totalPages={3} total={75} pageSize={25} onPageChange={vi.fn()} />);
    expect(screen.getByRole('button', { name: /Previous/i })).toBeEnabled();
    expect(screen.getByRole('button', { name: /Next/i })).toBeDisabled();
  });
});
