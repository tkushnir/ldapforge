import { describe, it, expect } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { UserAvatar } from './UserAvatar';

describe('UserAvatar', () => {
  it('renders initials monogram when src is absent', () => {
    render(<UserAvatar name="Alice Smith" username="alice" size="md" />);
    expect(screen.getByText('AS')).toBeInTheDocument();
  });

  it('renders image when src is provided and falls back to initials on error', () => {
    const { rerender } = render(<UserAvatar name="Alice Smith" username="alice" src="/api/v1/users/1/avatar?v=abc" />);
    const img = screen.getByRole('img', { name: 'Alice Smith' });
    expect(img).toHaveAttribute('src', '/api/v1/users/1/avatar?v=abc');

    fireEvent.error(img);
    expect(screen.queryByRole('img')).not.toBeInTheDocument();
    expect(screen.getByText('AS')).toBeInTheDocument();

    // Updating src resets fallback so new avatar attempts to load.
    rerender(<UserAvatar name="Alice Smith" username="alice" src="/api/v1/users/1/avatar?v=def" />);
    expect(screen.getByRole('img', { name: 'Alice Smith' })).toHaveAttribute('src', '/api/v1/users/1/avatar?v=def');
  });
});
