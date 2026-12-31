import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AvatarUploadModal } from './AvatarUploadModal';

describe('AvatarUploadModal', () => {
  const origImage = globalThis.Image;
  const origCreateObjectURL = URL.createObjectURL;
  const origRevokeObjectURL = URL.revokeObjectURL;

  beforeEach(() => {
    URL.createObjectURL = vi.fn(() => 'blob:mock-avatar');
    URL.revokeObjectURL = vi.fn();

    // Stub Image so onload fires synchronously with 600x400 dimensions in jsdom.
    class MockImage {
      naturalWidth = 600;
      naturalHeight = 400;
      onload: (() => void) | null = null;
      onerror: (() => void) | null = null;
      set src(_val: string) {
        queueMicrotask(() => {
          this.onload?.();
        });
      }
    }
    vi.stubGlobal('Image', MockImage);

    // Stub 2D canvas context and toBlob in jsdom.
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({
      clearRect: vi.fn(),
      fillRect: vi.fn(),
      save: vi.fn(),
      restore: vi.fn(),
      translate: vi.fn(),
      rotate: vi.fn(),
      scale: vi.fn(),
      drawImage: vi.fn(),
      fillStyle: '',
      imageSmoothingEnabled: true,
      imageSmoothingQuality: 'high',
    } as unknown as CanvasRenderingContext2D);

    vi.spyOn(HTMLCanvasElement.prototype, 'toBlob').mockImplementation((cb, type) => {
      cb(new Blob(['fake-image-bytes'], { type: type || 'image/jpeg' }));
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.stubGlobal('Image', origImage);
    URL.createObjectURL = origCreateObjectURL;
    URL.revokeObjectURL = origRevokeObjectURL;
  });

  it('rejects unsupported file types and displays configured limits', async () => {
    const user = userEvent.setup({ applyAccept: false });
    render(<AvatarUploadModal open maxSizePx={448} maxBytes={102400} onClose={vi.fn()} onConfirm={vi.fn()} />);

    expect(screen.getByText(/448×448 px/)).toBeInTheDocument();
    expect(screen.getByText(/100 KB/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save avatar' })).toBeDisabled();

    const badFile = new File(['hello'], 'doc.txt', { type: 'text/plain' });
    await user.upload(screen.getByTestId('avatar-file-input'), badFile);
    expect(await screen.findByText(/Unsupported image format/i)).toBeInTheDocument();
  });

  it('auto-selects PNG transparent for PNG uploads, supports format switching, and exports cropped blob', async () => {
    const user = userEvent.setup();
    const onConfirm = vi.fn();
    render(<AvatarUploadModal open maxSizePx={290} maxBytes={102400} onClose={vi.fn()} onConfirm={onConfirm} />);

    const pngFile = new File(['png-bytes'], 'logo.png', { type: 'image/png' });
    await user.upload(screen.getByTestId('avatar-file-input'), pngFile);

    // Wait for editor controls to appear once image loads.
    expect(await screen.findByRole('button', { name: /\+90°/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save avatar' })).toBeEnabled();

    // Rotate and zoom, then confirm as PNG (transparent).
    await user.click(screen.getByRole('button', { name: /\+90°/ }));
    await user.click(screen.getByRole('button', { name: 'Zoom in' }));
    await user.click(screen.getByRole('button', { name: 'Save avatar' }));

    await waitFor(() => {
      expect(onConfirm).toHaveBeenCalledWith(
        expect.objectContaining({
          format: 'png',
          filename: 'avatar.png',
          previewUrl: 'blob:mock-avatar',
        }),
      );
    });

    // Switch output format to JPEG and confirm again.
    await user.click(screen.getByRole('button', { name: 'JPEG' }));
    await user.click(screen.getByRole('button', { name: 'Save avatar' }));

    await waitFor(() => {
      expect(onConfirm).toHaveBeenLastCalledWith(
        expect.objectContaining({
          format: 'jpeg',
          filename: 'avatar.jpg',
        }),
      );
    });
  });
});
