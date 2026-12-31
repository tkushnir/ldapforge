import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { PasswordGeneratorModal } from './PasswordGeneratorModal';

describe('PasswordGeneratorModal', () => {
  it('generates a password honoring minLength and applies it on confirmation', async () => {
    const user = userEvent.setup();
    const onApply = vi.fn();
    const onClose = vi.fn();

    render(<PasswordGeneratorModal open minLength={20} onClose={onClose} onApply={onApply} />);

    const pwInput = document.querySelector('input[readonly]') as HTMLInputElement;
    expect(pwInput).not.toBeNull();
    expect(pwInput.value.length).toBe(20);
    expect(pwInput.type).toBe('text');

    // Toggle visibility to password type.
    await user.click(screen.getByTitle('Toggle visibility'));
    expect(pwInput.type).toBe('password');

    // Regenerate produces another 20-char password.
    await user.click(screen.getByRole('button', { name: /Regenerate/i }));
    expect(pwInput.value.length).toBe(20);

    const applied = pwInput.value;
    await user.click(screen.getByRole('button', { name: /Use Password/i }));
    expect(onApply).toHaveBeenCalledWith(applied);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('respects unchecked character classes', async () => {
    const user = userEvent.setup();
    render(<PasswordGeneratorModal open minLength={14} onClose={vi.fn()} onApply={vi.fn()} />);

    // Disable uppercase, lowercase, and symbols -> digits only.
    await user.click(screen.getByLabelText(/Uppercase/i));
    await user.click(screen.getByLabelText(/Lowercase/i));
    await user.click(screen.getByLabelText(/Symbols/i));

    const pwInput = document.querySelector('input[readonly]') as HTMLInputElement;
    expect(pwInput.value).toMatch(/^[2-9]{16}$/);
  });
});
