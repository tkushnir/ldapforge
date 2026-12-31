import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ConfirmDeleteModal } from './ConfirmDeleteModal';

describe('ConfirmDeleteModal', () => {
  it('renders nothing when closed', () => {
    const { container } = render(
      <ConfirmDeleteModal
        open={false}
        title="Delete user"
        prompt="Type alice"
        expectedName="alice"
        onClose={vi.fn()}
        onConfirm={vi.fn()}
      />,
    );
    expect(container.firstChild).toBeNull();
  });

  it('requires exact name match (case-insensitive, trimmed) before enabling Delete', async () => {
    const user = userEvent.setup();
    const onConfirm = vi.fn();
    const onClose = vi.fn();

    render(
      <ConfirmDeleteModal
        open
        title="Permanent Delete"
        warning="Destroys SID permanently"
        prompt='Type "alice" to confirm:'
        expectedName="alice"
        onClose={onClose}
        onConfirm={onConfirm}
      />,
    );

    expect(screen.getByText('Destroys SID permanently')).toBeInTheDocument();
    const deleteBtn = screen.getByRole('button', { name: 'Delete' });
    const input = screen.getByPlaceholderText('alice');
    expect(deleteBtn).toBeDisabled();

    await user.type(input, 'bob');
    expect(deleteBtn).toBeDisabled();

    await user.clear(input);
    await user.type(input, '  ALICE  ');
    expect(deleteBtn).toBeEnabled();

    await user.click(deleteBtn);
    expect(onConfirm).toHaveBeenCalledWith('  ALICE  ');

    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});
