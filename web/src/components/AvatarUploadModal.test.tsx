import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AvatarUploadModal } from './AvatarUploadModal';

describe('AvatarUploadModal', () => {
  const origImage = globalThis.Image;
  const origFetch = globalThis.fetch;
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
    vi.stubGlobal('fetch', origFetch);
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

  it('preloads existing server avatar for further cropping and preserves PNG format', async () => {
    const user = userEvent.setup();
    const onConfirm = vi.fn();
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      headers: new Headers({ 'Content-Type': 'image/png' }),
      blob: async () => new Blob(['png-bytes'], { type: 'image/png' }),
    });
    vi.stubGlobal('fetch', fetchMock);

    render(
      <AvatarUploadModal
        open
        initialImageUrl="/api/v1/users/u1/avatar?v=etag123"
        maxSizePx={290}
        maxBytes={102400}
        onClose={vi.fn()}
        onConfirm={onConfirm}
        onRemove={vi.fn()}
      />,
    );

    expect(await screen.findByRole('button', { name: 'Clear image' })).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/users/u1/avatar?v=etag123',
      expect.objectContaining({ credentials: 'same-origin' }),
    );

    // Zoom in on the preloaded image and save re-cropped PNG.
    await user.click(screen.getByRole('button', { name: 'Zoom in' }));
    await user.click(screen.getByRole('button', { name: 'Save avatar' }));

    await waitFor(() => {
      expect(onConfirm).toHaveBeenCalledWith(
        expect.objectContaining({
          format: 'png',
          filename: 'avatar.png',
        }),
      );
    });
  });

  it('supports clearing the preloaded image, restoring it, and confirming removal', async () => {
    const user = userEvent.setup();
    const onRemove = vi.fn();
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        headers: new Headers({ 'Content-Type': 'image/jpeg' }),
        blob: async () => new Blob(['jpg-bytes'], { type: 'image/jpeg' }),
      }),
    );

    render(
      <AvatarUploadModal
        open
        initialImageUrl="/api/v1/users/u1/avatar?v=etag123"
        onClose={vi.fn()}
        onConfirm={vi.fn()}
        onRemove={onRemove}
      />,
    );

    // Clear current image -> dropzone and Restore/Remove controls appear.
    await user.click(await screen.findByRole('button', { name: 'Clear image' }));
    expect(screen.getByText(/Current image cleared/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Remove avatar' })).toBeEnabled();

    // Restore current image brings the cropper and Save button back.
    await user.click(screen.getByRole('button', { name: 'Restore current' }));
    expect(await screen.findByRole('button', { name: 'Save avatar' })).toBeEnabled();

    // Clear again and confirm removal calls onRemove.
    await user.click(screen.getByRole('button', { name: 'Clear image' }));
    await user.click(screen.getByRole('button', { name: 'Remove avatar' }));
    await waitFor(() => {
      expect(onRemove).toHaveBeenCalledTimes(1);
    });
  });

  it('clears a newly uploaded image back to empty state when no initial image exists', async () => {
    const user = userEvent.setup();
    render(<AvatarUploadModal open onClose={vi.fn()} onConfirm={vi.fn()} />);

    const jpgFile = new File(['jpg-bytes'], 'photo.jpg', { type: 'image/jpeg' });
    await user.upload(screen.getByTestId('avatar-file-input'), jpgFile);
    expect(await screen.findByRole('button', { name: 'Clear image' })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Clear image' }));
    expect(screen.queryByRole('button', { name: 'Clear image' })).not.toBeInTheDocument();
    expect(screen.queryByText(/Current image cleared/i)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save avatar' })).toBeDisabled();
  });

  it('preloads local blob URL without fetching or revoking parent-owned URL on close', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    const { rerender } = render(
      <AvatarUploadModal
        open
        initialImageUrl="blob:parent-pending-avatar"
        initialFormat="png"
        onClose={vi.fn()}
        onConfirm={vi.fn()}
      />,
    );

    expect(await screen.findByRole('button', { name: 'Clear image' })).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();

    rerender(
      <AvatarUploadModal
        open={false}
        initialImageUrl="blob:parent-pending-avatar"
        initialFormat="png"
        onClose={vi.fn()}
        onConfirm={vi.fn()}
      />,
    );

    expect(URL.revokeObjectURL).not.toHaveBeenCalledWith('blob:parent-pending-avatar');
  });

  it('falls back to upload dropzone with an error notice if loading initial image fails', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 404,
      }),
    );

    render(
      <AvatarUploadModal
        open
        initialImageUrl="/api/v1/users/u1/avatar?v=missing"
        onClose={vi.fn()}
        onConfirm={vi.fn()}
      />,
    );

    expect(await screen.findByText(/Could not load the current avatar/i)).toBeInTheDocument();
    expect(screen.getByText(/Click to choose an image/i)).toBeInTheDocument();
  });
});
