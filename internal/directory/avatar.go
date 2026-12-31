package directory

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
	"image/png"
	"math"
	"net/http"
)

const (
	DefaultAvatarMaxSizePx = 290
	DefaultAvatarMaxBytes  = 102400 // 100 KiB — Samba AD / Active Directory thumbnailPhoto limit.
	maxAvatarSourceDim     = 4096   // Decompression bomb guard (16 MP cap).
	minAvatarFitDim        = 32
)

// ProcessedAvatar holds a validated, metadata-stripped, resized avatar ready for directory storage.
type ProcessedAvatar struct {
	Data        []byte
	ContentType string
	Width       int
	Height      int
	ETag        string
}

// AvatarETag returns a short stable hex digest for cache-busting and HTTP ETag validation.
func AvatarETag(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// DetectAvatarContentType sniffs a safe image MIME type from stored avatar bytes.
func DetectAvatarContentType(raw []byte) string {
	if len(raw) == 0 {
		return "application/octet-stream"
	}
	ct := http.DetectContentType(raw)
	switch ct {
	case "image/png", "image/jpeg", "image/gif", "image/webp":
		return ct
	default:
		return "application/octet-stream"
	}
}

// ProcessAvatar decodes a JPEG or PNG upload, strips metadata, center-crops to a square if needed,
// scales within maxSizePx, preserves transparency for PNG, and ensures output fits within maxBytes.
func ProcessAvatar(raw []byte, maxSizePx, maxBytes int) (*ProcessedAvatar, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty image payload", ErrInvalidAvatar)
	}
	if maxSizePx <= 0 {
		maxSizePx = DefaultAvatarMaxSizePx
	}
	if maxBytes <= 0 {
		maxBytes = DefaultAvatarMaxBytes
	}

	cfg, format, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidAvatar, err)
	}
	if format != "jpeg" && format != "png" {
		return nil, fmt.Errorf("%w: unsupported image format %q (allowed: JPEG, PNG)", ErrInvalidAvatar, format)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxAvatarSourceDim || cfg.Height > maxAvatarSourceDim {
		return nil, fmt.Errorf("%w: dimensions %dx%d out of allowed bounds (1..%d)", ErrInvalidAvatar, cfg.Width, cfg.Height, maxAvatarSourceDim)
	}

	src, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidAvatar, err)
	}

	square := centerCropSquareNRGBA(src)
	side := square.Bounds().Dx()
	if side > maxSizePx {
		side = maxSizePx
		square = resizeSquareNRGBA(square, side)
	}

	if format == "png" {
		return encodePNGWithinLimit(square, maxBytes)
	}
	return encodeJPEGWithinLimit(square, maxBytes)
}

func encodeJPEGWithinLimit(src *image.NRGBA, maxBytes int) (*ProcessedAvatar, error) {
	qualities := []int{90, 84, 78, 72, 65, 58, 50, 42}
	cur := src
	for range 7 {
		opaque := flattenToWhite(cur)
		for _, q := range qualities {
			var buf bytes.Buffer
			if err := jpeg.Encode(&buf, opaque, &jpeg.Options{Quality: q}); err != nil {
				return nil, fmt.Errorf("encode jpeg avatar: %w", err)
			}
			if buf.Len() <= maxBytes {
				data := buf.Bytes()
				return &ProcessedAvatar{
					Data:        data,
					ContentType: "image/jpeg",
					Width:       cur.Bounds().Dx(),
					Height:      cur.Bounds().Dy(),
					ETag:        AvatarETag(data),
				}, nil
			}
		}
		side := cur.Bounds().Dx()
		if side <= minAvatarFitDim {
			break
		}
		nextSide := max(minAvatarFitDim, (side*80)/100)
		if nextSide == side {
			nextSide = side - 1
		}
		cur = resizeSquareNRGBA(src, nextSide)
	}
	return nil, fmt.Errorf("%w: could not compress JPEG under %d bytes", ErrAvatarTooLarge, maxBytes)
}

func encodePNGWithinLimit(src *image.NRGBA, maxBytes int) (*ProcessedAvatar, error) {
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	cur := src
	for range 12 {
		var buf bytes.Buffer
		if err := enc.Encode(&buf, cur); err != nil {
			return nil, fmt.Errorf("encode png avatar: %w", err)
		}
		if buf.Len() <= maxBytes {
			data := buf.Bytes()
			return &ProcessedAvatar{
				Data:        data,
				ContentType: "image/png",
				Width:       cur.Bounds().Dx(),
				Height:      cur.Bounds().Dy(),
				ETag:        AvatarETag(data),
			}, nil
		}
		side := cur.Bounds().Dx()
		if side <= minAvatarFitDim {
			break
		}
		nextSide := max(minAvatarFitDim, (side*85)/100)
		if nextSide == side {
			nextSide = side - 1
		}
		cur = resizeSquareNRGBA(src, nextSide)
	}
	return nil, fmt.Errorf("%w: could not compress PNG under %d bytes (try JPEG or smaller dimensions)", ErrAvatarTooLarge, maxBytes)
}

func centerCropSquareNRGBA(src image.Image) *image.NRGBA {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	side := min(w, h)
	offX := b.Min.X + (w-side)/2
	offY := b.Min.Y + (h-side)/2
	dst := image.NewNRGBA(image.Rect(0, 0, side, side))
	draw.Draw(dst, dst.Bounds(), src, image.Pt(offX, offY), draw.Src)
	return dst
}

func flattenToWhite(src *image.NRGBA) *image.RGBA {
	b := src.Bounds()
	dst := image.NewRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	draw.Draw(dst, dst.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
	draw.Draw(dst, dst.Bounds(), src, b.Min, draw.Over)
	return dst
}

// resizeSquareNRGBA performs premultiplied-alpha area-averaged downscaling (or bilinear scaling)
// to avoid dark halos around transparent edges in PNG avatars.
func resizeSquareNRGBA(src *image.NRGBA, dstSize int) *image.NRGBA {
	srcSize := src.Bounds().Dx()
	if dstSize == srcSize {
		out := image.NewNRGBA(image.Rect(0, 0, dstSize, dstSize))
		copy(out.Pix, src.Pix)
		return out
	}

	dst := image.NewNRGBA(image.Rect(0, 0, dstSize, dstSize))
	scale := float64(srcSize) / float64(dstSize)

	for dy := range dstSize {
		sy0 := float64(dy) * scale
		sy1 := float64(dy+1) * scale
		if scale < 1.0 {
			sy0 = math.Max(0, sy0)
			sy1 = math.Min(float64(srcSize), sy0+1.0)
		}
		iy0 := int(math.Floor(sy0))
		iy1 := min(srcSize-1, int(math.Ceil(sy1))-1)
		if iy1 < iy0 {
			iy1 = iy0
		}

		for dx := range dstSize {
			sx0 := float64(dx) * scale
			sx1 := float64(dx+1) * scale
			if scale < 1.0 {
				sx0 = math.Max(0, sx0)
				sx1 = math.Min(float64(srcSize), sx0+1.0)
			}
			ix0 := int(math.Floor(sx0))
			ix1 := min(srcSize-1, int(math.Ceil(sx1))-1)
			if ix1 < ix0 {
				ix1 = ix0
			}

			var sumR, sumG, sumB, sumA, totalW float64
			for sy := iy0; sy <= iy1; sy++ {
				wy := math.Min(sy1, float64(sy+1)) - math.Max(sy0, float64(sy))
				if wy <= 0 {
					wy = 1.0
				}
				for sx := ix0; sx <= ix1; sx++ {
					wx := math.Min(sx1, float64(sx+1)) - math.Max(sx0, float64(sx))
					if wx <= 0 {
						wx = 1.0
					}
					w := wx * wy
					off := src.PixOffset(sx, sy)
					a := float64(src.Pix[off+3]) / 255.0
					sumR += float64(src.Pix[off+0]) * a * w
					sumG += float64(src.Pix[off+1]) * a * w
					sumB += float64(src.Pix[off+2]) * a * w
					sumA += a * w
					totalW += w
				}
			}

			dOff := dst.PixOffset(dx, dy)
			if totalW > 0 && sumA > 0 {
				avgA := sumA / totalW
				dst.Pix[dOff+0] = clampByte(sumR / sumA)
				dst.Pix[dOff+1] = clampByte(sumG / sumA)
				dst.Pix[dOff+2] = clampByte(sumB / sumA)
				dst.Pix[dOff+3] = clampByte(avgA * 255.0)
			}
		}
	}
	return dst
}

func clampByte(v float64) uint8 {
	if v <= 0 {
		return 0
	}
	if v >= 255 {
		return 255
	}
	return uint8(math.Round(v))
}
