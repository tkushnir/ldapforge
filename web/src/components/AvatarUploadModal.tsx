import React, { useState, useRef, useEffect, useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Upload,
  X,
  ZoomIn,
  ZoomOut,
  RotateCcw,
  RotateCw,
  RefreshCw,
  AlertCircle,
  Image as ImageIcon,
  Trash2,
  Loader2,
} from 'lucide-react';

export interface CroppedAvatarResult {
  blob: Blob;
  format: 'jpeg' | 'png';
  previewUrl: string;
  filename: string;
}

interface Props {
  open: boolean;
  initialImageUrl?: string | null;
  initialFormat?: 'jpeg' | 'png';
  maxSizePx?: number;
  maxBytes?: number;
  busy?: boolean;
  error?: string | null;
  onClose: () => void;
  onConfirm: (result: CroppedAvatarResult) => Promise<void> | void;
  onRemove?: () => Promise<void> | void;
}

const VIEWPORT = 280;
const MIN_ZOOM = 1;
const MAX_ZOOM = 4;

function clamp(v: number, minVal: number, maxVal: number): number {
  return Math.max(minVal, Math.min(maxVal, v));
}

function detectFormatFromMime(mime: string, fallback: 'jpeg' | 'png' = 'jpeg'): 'jpeg' | 'png' {
  const ct = mime.toLowerCase();
  if (ct.includes('png') || ct.includes('webp')) return 'png';
  if (ct.includes('jpeg') || ct.includes('jpg')) return 'jpeg';
  return fallback;
}

function detectFormatFromDataUrl(url: string, fallback: 'jpeg' | 'png' = 'jpeg'): 'jpeg' | 'png' {
  const m = /^data:([^;,]+)/i.exec(url);
  return m ? detectFormatFromMime(m[1], fallback) : fallback;
}

function getEffectiveDims(img: HTMLImageElement, rotation: number): { effW: number; effH: number } {
  if (rotation % 180 === 0) {
    return { effW: img.naturalWidth, effH: img.naturalHeight };
  }
  return { effW: img.naturalHeight, effH: img.naturalWidth };
}

function clampOffset(
  img: HTMLImageElement,
  rotation: number,
  zoom: number,
  ox: number,
  oy: number,
): { x: number; y: number } {
  const { effW, effH } = getEffectiveDims(img, rotation);
  const baseScale = VIEWPORT / Math.min(effW, effH);
  const dispW = effW * baseScale * zoom;
  const dispH = effH * baseScale * zoom;
  const maxX = Math.max(0, (dispW - VIEWPORT) / 2);
  const maxY = Math.max(0, (dispH - VIEWPORT) / 2);
  return { x: clamp(ox, -maxX, maxX), y: clamp(oy, -maxY, maxY) };
}

function renderToCanvas(
  canvas: HTMLCanvasElement,
  img: HTMLImageElement,
  rotation: number,
  zoom: number,
  offsetX: number,
  offsetY: number,
  format: 'jpeg' | 'png',
) {
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  const size = canvas.width;
  const ratio = size / VIEWPORT;
  const { effW, effH } = getEffectiveDims(img, rotation);
  const baseScale = VIEWPORT / Math.min(effW, effH);
  const displayScale = baseScale * zoom;

  ctx.clearRect(0, 0, size, size);
  if (format === 'jpeg') {
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, size, size);
  }
  ctx.save();
  ctx.translate(size / 2 + offsetX * ratio, size / 2 + offsetY * ratio);
  ctx.rotate((rotation * Math.PI) / 180);
  ctx.scale(displayScale * ratio, displayScale * ratio);
  ctx.imageSmoothingEnabled = true;
  ctx.imageSmoothingQuality = 'high';
  ctx.drawImage(img, -img.naturalWidth / 2, -img.naturalHeight / 2, img.naturalWidth, img.naturalHeight);
  ctx.restore();
}

export function AvatarUploadModal({
  open,
  initialImageUrl = null,
  initialFormat,
  maxSizePx = 290,
  maxBytes = 102400,
  busy = false,
  error = null,
  onClose,
  onConfirm,
  onRemove,
}: Props) {
  const { t } = useTranslation();
  const tRef = useRef(t);
  tRef.current = t;

  const fileInputRef = useRef<HTMLInputElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const ownedObjectUrlRef = useRef<string | null>(null);
  const abortControllerRef = useRef<AbortController | null>(null);
  const loadSeqRef = useRef(0);
  const initialImageUrlRef = useRef(initialImageUrl);
  const initialFormatRef = useRef(initialFormat);
  initialImageUrlRef.current = initialImageUrl;
  initialFormatRef.current = initialFormat;

  const dragStateRef = useRef<{ active: boolean; startX: number; startY: number; origX: number; origY: number }>({
    active: false,
    startX: 0,
    startY: 0,
    origX: 0,
    origY: 0,
  });

  const [loadedImg, setLoadedImg] = useState<HTMLImageElement | null>(null);
  const [loadingInitial, setLoadingInitial] = useState(false);
  const [clearedExisting, setClearedExisting] = useState(false);
  const [format, setFormat] = useState<'jpeg' | 'png'>('jpeg');
  const [zoom, setZoom] = useState(1);
  const [rotation, setRotation] = useState(0);
  const [offset, setOffset] = useState({ x: 0, y: 0 });
  const [localError, setLocalError] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);

  const replaceOwnedUrl = useCallback((nextUrl: string | null) => {
    if (ownedObjectUrlRef.current) {
      URL.revokeObjectURL(ownedObjectUrlRef.current);
    }
    ownedObjectUrlRef.current = nextUrl;
  }, []);

  const resetEditor = useCallback(() => {
    abortControllerRef.current?.abort();
    abortControllerRef.current = null;
    loadSeqRef.current += 1;
    replaceOwnedUrl(null);
    setLoadedImg(null);
    setLoadingInitial(false);
    setClearedExisting(false);
    setFormat('jpeg');
    setZoom(1);
    setRotation(0);
    setOffset({ x: 0, y: 0 });
    setLocalError(null);
    setExporting(false);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  }, [replaceOwnedUrl]);

  const loadInitialImage = useCallback(
    async (url: string, fallbackFormat?: 'jpeg' | 'png') => {
      abortControllerRef.current?.abort();
      abortControllerRef.current = null;
      const seq = ++loadSeqRef.current;

      setLoadingInitial(true);
      setLocalError(null);
      setClearedExisting(false);

      const loadIntoCanvas = (src: string, fmt: 'jpeg' | 'png', ownsUrl: boolean) => {
        const img = new Image();
        img.onload = () => {
          if (loadSeqRef.current !== seq) {
            if (ownsUrl) URL.revokeObjectURL(src);
            return;
          }
          replaceOwnedUrl(ownsUrl ? src : null);
          setLoadedImg(img);
          setFormat(fmt);
          setZoom(1);
          setRotation(0);
          setOffset({ x: 0, y: 0 });
          setLoadingInitial(false);
        };
        img.onerror = () => {
          if (ownsUrl) URL.revokeObjectURL(src);
          if (loadSeqRef.current !== seq) return;
          setLocalError(tRef.current('avatar.loadCurrentError'));
          setLoadingInitial(false);
        };
        img.src = src;
      };

      if (url.startsWith('blob:') || url.startsWith('data:')) {
        const detected = url.startsWith('data:')
          ? detectFormatFromDataUrl(url, fallbackFormat ?? 'jpeg')
          : (fallbackFormat ?? 'jpeg');
        loadIntoCanvas(url, detected, false);
        return;
      }

      const controller = new AbortController();
      abortControllerRef.current = controller;
      try {
        const resp = await fetch(url, {
          credentials: 'same-origin',
          signal: controller.signal,
        });
        if (!resp.ok) {
          throw new Error(`HTTP ${resp.status}`);
        }
        const blob = await resp.blob();
        if (controller.signal.aborted || loadSeqRef.current !== seq) return;
        const mime = resp.headers.get('content-type') || blob.type || '';
        const detected = detectFormatFromMime(mime, fallbackFormat ?? 'jpeg');
        const objUrl = URL.createObjectURL(blob);
        loadIntoCanvas(objUrl, detected, true);
      } catch (e) {
        if (controller.signal.aborted || loadSeqRef.current !== seq) return;
        if (e instanceof DOMException && e.name === 'AbortError') return;
        setLocalError(tRef.current('avatar.loadCurrentError'));
        setLoadingInitial(false);
      }
    },
    [replaceOwnedUrl],
  );

  useEffect(() => {
    if (!open) {
      resetEditor();
      return;
    }
    const url = initialImageUrlRef.current;
    if (url) {
      void loadInitialImage(url, initialFormatRef.current);
    }
    return () => {
      abortControllerRef.current?.abort();
      abortControllerRef.current = null;
    };
  }, [open, resetEditor, loadInitialImage]);

  useEffect(() => {
    return () => {
      abortControllerRef.current?.abort();
      abortControllerRef.current = null;
      if (ownedObjectUrlRef.current) {
        URL.revokeObjectURL(ownedObjectUrlRef.current);
        ownedObjectUrlRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    if (!loadedImg || !canvasRef.current) return;
    renderToCanvas(canvasRef.current, loadedImg, rotation, zoom, offset.x, offset.y, format);
  }, [loadedImg, rotation, zoom, offset, format]);

  if (!open) return null;

  const loadFile = (file: File) => {
    setLocalError(null);
    if (!['image/jpeg', 'image/png', 'image/webp'].includes(file.type)) {
      setLocalError(t('avatar.unsupportedFormat'));
      return;
    }
    if (file.size > 8 * 1024 * 1024) {
      setLocalError(t('avatar.fileTooLarge'));
      return;
    }

    abortControllerRef.current?.abort();
    abortControllerRef.current = null;
    const seq = ++loadSeqRef.current;

    const objUrl = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      if (loadSeqRef.current !== seq) {
        URL.revokeObjectURL(objUrl);
        return;
      }
      replaceOwnedUrl(objUrl);
      setLoadedImg(img);
      setClearedExisting(false);
      setLoadingInitial(false);
      setFormat(file.type === 'image/png' || file.type === 'image/webp' ? 'png' : 'jpeg');
      setZoom(1);
      setRotation(0);
      setOffset({ x: 0, y: 0 });
    };
    img.onerror = () => {
      URL.revokeObjectURL(objUrl);
      if (loadSeqRef.current !== seq) return;
      setLocalError(t('avatar.loadError'));
    };
    img.src = objUrl;
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (file) loadFile(file);
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    const file = e.dataTransfer.files?.[0];
    if (file) loadFile(file);
  };

  const handleClearImage = () => {
    abortControllerRef.current?.abort();
    abortControllerRef.current = null;
    loadSeqRef.current += 1;
    replaceOwnedUrl(null);
    setLoadedImg(null);
    setLoadingInitial(false);
    setZoom(1);
    setRotation(0);
    setOffset({ x: 0, y: 0 });
    setLocalError(null);
    setClearedExisting(Boolean(initialImageUrl));
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const handleRestoreCurrent = () => {
    if (!initialImageUrl) return;
    void loadInitialImage(initialImageUrl, initialFormat);
  };

  const applyZoom = (nextZoom: number) => {
    const clampedZoom = clamp(nextZoom, MIN_ZOOM, MAX_ZOOM);
    setZoom(clampedZoom);
    if (loadedImg) {
      setOffset((prev) => clampOffset(loadedImg, rotation, clampedZoom, prev.x, prev.y));
    }
  };

  const applyRotate = (delta: number) => {
    const nextRot = (rotation + delta + 360) % 360;
    setRotation(nextRot);
    if (loadedImg) {
      setOffset((prev) => clampOffset(loadedImg, nextRot, zoom, prev.x, prev.y));
    }
  };

  const handlePointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (!loadedImg) return;
    e.currentTarget.setPointerCapture?.(e.pointerId);
    dragStateRef.current = {
      active: true,
      startX: e.clientX,
      startY: e.clientY,
      origX: offset.x,
      origY: offset.y,
    };
  };

  const handlePointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (!dragStateRef.current.active || !loadedImg) return;
    const dx = e.clientX - dragStateRef.current.startX;
    const dy = e.clientY - dragStateRef.current.startY;
    setOffset(clampOffset(loadedImg, rotation, zoom, dragStateRef.current.origX + dx, dragStateRef.current.origY + dy));
  };

  const handlePointerUp = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (!dragStateRef.current.active) return;
    dragStateRef.current.active = false;
    e.currentTarget.releasePointerCapture?.(e.pointerId);
  };

  const handleWheel = (e: React.WheelEvent<HTMLCanvasElement>) => {
    if (!loadedImg) return;
    e.preventDefault();
    const step = e.deltaY < 0 ? 0.15 : -0.15;
    applyZoom(zoom + step);
  };

  const handleApply = async () => {
    if (!loadedImg) return;
    setLocalError(null);
    setExporting(true);
    try {
      const { effW, effH } = getEffectiveDims(loadedImg, rotation);
      const cropSourceSide = Math.round(Math.min(effW, effH) / zoom);
      const outSize = clamp(Math.min(maxSizePx, Math.max(32, cropSourceSide)), 32, maxSizePx);

      const outCanvas = document.createElement('canvas');
      outCanvas.width = outSize;
      outCanvas.height = outSize;
      renderToCanvas(outCanvas, loadedImg, rotation, zoom, offset.x, offset.y, format);

      const mime = format === 'png' ? 'image/png' : 'image/jpeg';
      const blob = await new Promise<Blob>((resolve, reject) => {
        outCanvas.toBlob(
          (b) => (b ? resolve(b) : reject(new Error('Failed to export cropped image'))),
          mime,
          format === 'jpeg' ? 0.9 : undefined,
        );
      });
      const previewUrl = URL.createObjectURL(blob);
      const filename = format === 'png' ? 'avatar.png' : 'avatar.jpg';
      await onConfirm({ blob, format, previewUrl, filename });
    } catch (e) {
      setLocalError(e instanceof Error ? e.message : String(e));
    } finally {
      setExporting(false);
    }
  };

  const handleRemove = async () => {
    if (!onRemove) return;
    setLocalError(null);
    setExporting(true);
    try {
      await onRemove();
    } catch (e) {
      setLocalError(e instanceof Error ? e.message : String(e));
    } finally {
      setExporting(false);
    }
  };

  const maxKB = Math.round(maxBytes / 1024);
  const shownError = localError || error;
  const isWorking = busy || exporting;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/60 p-4 backdrop-blur-xs">
      <div className="w-full max-w-lg rounded-xl border border-slate-200 bg-white p-6 shadow-2xl">
        <div className="mb-4 flex items-center justify-between">
          <div className="flex items-center gap-2 font-semibold text-slate-900">
            <ImageIcon className="h-5 w-5 text-indigo-600" />
            <span>{t('avatar.modalTitle')}</span>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={t('app.close')}
            className="rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-600"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {shownError && (
          <div className="mb-4 flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
            <span className="min-w-0 [overflow-wrap:anywhere]">{shownError}</span>
          </div>
        )}

        <input
          ref={fileInputRef}
          type="file"
          accept="image/jpeg,image/png,image/webp"
          onChange={handleFileChange}
          className="hidden"
          data-testid="avatar-file-input"
        />

        {loadingInitial ? (
          <div
            className="flex flex-col items-center justify-center rounded-xl border border-slate-200 bg-slate-50 px-6 text-center"
            style={{ height: VIEWPORT }}
          >
            <Loader2 className="mb-2 h-7 w-7 animate-spin text-indigo-600" />
            <p className="text-sm text-slate-600">{t('avatar.loadingCurrent')}</p>
          </div>
        ) : !loadedImg ? (
          <div className="space-y-3">
            {clearedExisting && initialImageUrl && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900">
                <span>{onRemove ? t('avatar.clearedNotice') : t('avatar.clearedSelectNotice')}</span>
                <button
                  type="button"
                  disabled={isWorking}
                  onClick={handleRestoreCurrent}
                  className="shrink-0 font-semibold text-amber-900 underline hover:text-amber-700 disabled:opacity-50"
                >
                  {t('avatar.restoreCurrent')}
                </button>
              </div>
            )}
            <div
              onDragOver={(e) => e.preventDefault()}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  fileInputRef.current?.click();
                }
              }}
              className="flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed border-slate-300 bg-slate-50 px-6 py-12 text-center transition-colors hover:border-indigo-400 hover:bg-indigo-50/40"
            >
              <Upload className="mb-3 h-8 w-8 text-indigo-500" />
              <p className="text-sm font-medium text-slate-800">{t('avatar.dropHint')}</p>
              <p className="mt-1 text-xs text-slate-500">
                {t('avatar.limitsHint', { px: maxSizePx, kb: maxKB })}
              </p>
            </div>
          </div>
        ) : (
          <div
            className="space-y-4"
            onDragOver={(e) => e.preventDefault()}
            onDrop={handleDrop}
          >
            <div className="flex flex-col items-center gap-2">
              <div
                className="relative overflow-hidden rounded-xl border border-slate-300 shadow-inner"
                style={{
                  width: VIEWPORT,
                  height: VIEWPORT,
                  backgroundImage:
                    'linear-gradient(45deg, #e2e8f0 25%, transparent 25%), linear-gradient(-45deg, #e2e8f0 25%, transparent 25%), linear-gradient(45deg, transparent 75%, #e2e8f0 75%), linear-gradient(-45deg, transparent 75%, #e2e8f0 75%)',
                  backgroundSize: '16px 16px',
                  backgroundPosition: '0 0, 0 8px, 8px -8px, -8px 0px',
                }}
              >
                <canvas
                  ref={canvasRef}
                  width={VIEWPORT}
                  height={VIEWPORT}
                  onPointerDown={handlePointerDown}
                  onPointerMove={handlePointerMove}
                  onPointerUp={handlePointerUp}
                  onPointerCancel={handlePointerUp}
                  onWheel={handleWheel}
                  className="block h-full w-full touch-none cursor-grab active:cursor-grabbing"
                />
                {/* Circular avatar guide overlay */}
                <div className="pointer-events-none absolute inset-0 rounded-full ring-2 ring-white/90 shadow-[0_0_0_9999px_rgba(15,23,42,0.35)]" />
              </div>
              <p className="text-xs text-slate-500">{t('avatar.dragZoomHint')}</p>
            </div>

            {/* Zoom slider */}
            <div className="space-y-2">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => applyZoom(zoom - 0.2)}
                  aria-label={t('avatar.zoomOut')}
                  className="rounded-lg border border-slate-300 p-1.5 text-slate-600 hover:bg-slate-50"
                >
                  <ZoomOut className="h-4 w-4" />
                </button>
                <input
                  type="range"
                  aria-label={t('avatar.zoom')}
                  min={MIN_ZOOM}
                  max={MAX_ZOOM}
                  step={0.05}
                  value={zoom}
                  onChange={(e) => applyZoom(Number(e.target.value))}
                  className="flex-1 accent-indigo-600"
                />
                <button
                  type="button"
                  onClick={() => applyZoom(zoom + 0.2)}
                  aria-label={t('avatar.zoomIn')}
                  className="rounded-lg border border-slate-300 p-1.5 text-slate-600 hover:bg-slate-50"
                >
                  <ZoomIn className="h-4 w-4" />
                </button>
                <span className="w-10 text-right font-mono text-xs text-slate-600">{zoom.toFixed(1)}×</span>
              </div>

              {/* Rotate, reset, choose another */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => applyRotate(-90)}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    <span>-90°</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => applyRotate(90)}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    <RotateCw className="h-3.5 w-3.5" />
                    <span>+90°</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setZoom(1);
                      setRotation(0);
                      setOffset({ x: 0, y: 0 });
                    }}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                    <span>{t('avatar.reset')}</span>
                  </button>
                </div>

                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="text-xs font-medium text-indigo-600 hover:underline"
                >
                  {t('avatar.changeImage')}
                </button>
              </div>
            </div>

            {/* Output Format Toggle (JPEG vs Transparent PNG) */}
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2">
              <span className="text-xs font-medium text-slate-700">{t('avatar.outputFormat')}</span>
              <div className="inline-flex rounded-lg border border-slate-300 bg-white p-0.5 text-xs">
                <button
                  type="button"
                  onClick={() => setFormat('jpeg')}
                  className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                    format === 'jpeg' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  JPEG
                </button>
                <button
                  type="button"
                  onClick={() => setFormat('png')}
                  className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                    format === 'png' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {t('avatar.pngTransparent')}
                </button>
              </div>
            </div>

            <p className="text-[11px] text-slate-500">
              {t('avatar.limitsHint', { px: maxSizePx, kb: maxKB })}
            </p>
          </div>
        )}

        <div className="mt-5 flex flex-wrap items-center justify-between gap-2">
          <div>
            {loadedImg && !loadingInitial && (
              <button
                type="button"
                disabled={isWorking}
                onClick={handleClearImage}
                className="inline-flex items-center gap-1.5 rounded-lg border border-rose-200 bg-white px-3 py-2 text-sm font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-50"
              >
                <Trash2 className="h-4 w-4" />
                <span>{t('avatar.clearImage')}</span>
              </button>
            )}
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={isWorking}
              onClick={onClose}
              className="rounded-lg border border-slate-300 px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              {t('app.cancel')}
            </button>
            {!loadedImg && clearedExisting && onRemove ? (
              <button
                type="button"
                disabled={isWorking}
                onClick={handleRemove}
                className="rounded-lg bg-rose-600 px-4 py-2 text-sm font-semibold text-white hover:bg-rose-700 disabled:cursor-not-allowed disabled:opacity-40"
              >
                {isWorking ? t('avatar.removing') : t('avatar.removeConfirm')}
              </button>
            ) : (
              <button
                type="button"
                disabled={!loadedImg || isWorking}
                onClick={handleApply}
                className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-40"
              >
                {isWorking ? t('avatar.saving') : t('avatar.apply')}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
