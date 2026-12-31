package directory

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"testing"
)

func makeTestJPEG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.SetRGBA(x, y, color.RGBA{
				R: uint8((x*17 + y*31) % 256),
				G: uint8((x*43 + y*13) % 256),
				B: uint8((x*7 + y*53) % 256),
				A: 255,
			})
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 95}); err != nil {
		t.Fatalf("encode test jpeg: %v", err)
	}
	return buf.Bytes()
}

func makeTransparentTestPNG(t *testing.T, w, h int, noisy bool) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			// Keep top-left corner fully transparent to verify alpha preservation.
			if x < w/4 && y < h/4 {
				img.SetNRGBA(x, y, color.NRGBA{R: 0, G: 0, B: 0, A: 0})
				continue
			}
			if noisy {
				// Deterministic pseudo-random pattern that compresses poorly as PNG.
				v := uint32((x*73856093)^(y*19349663)) ^ uint32(x*y*83492791)
				img.SetNRGBA(x, y, color.NRGBA{
					R: uint8(v),
					G: uint8(v >> 8),
					B: uint8(v >> 16),
					A: 255,
				})
			} else {
				img.SetNRGBA(x, y, color.NRGBA{R: 79, G: 70, B: 229, A: 255})
			}
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode test png: %v", err)
	}
	return buf.Bytes()
}

func TestProcessAvatarJPEGAndCustomSizes(t *testing.T) {
	// Non-square 600x400 JPEG resized to default 290x290 within 100 KiB.
	raw := makeTestJPEG(t, 600, 400)
	res, err := ProcessAvatar(raw, DefaultAvatarMaxSizePx, DefaultAvatarMaxBytes)
	if err != nil {
		t.Fatalf("ProcessAvatar(jpeg 290) failed: %v", err)
	}
	if res.ContentType != "image/jpeg" {
		t.Fatalf("expected image/jpeg, got %q", res.ContentType)
	}
	if res.Width != 290 || res.Height != 290 {
		t.Fatalf("expected 290x290 square, got %dx%d", res.Width, res.Height)
	}
	if len(res.Data) > DefaultAvatarMaxBytes {
		t.Fatalf("expected <= %d bytes, got %d", DefaultAvatarMaxBytes, len(res.Data))
	}
	if res.ETag == "" || res.ETag != AvatarETag(res.Data) {
		t.Fatalf("unexpected ETag %q", res.ETag)
	}

	// Custom configured 512x512 target (like Windows logon avatars).
	big := makeTestJPEG(t, 700, 700)
	res512, err := ProcessAvatar(big, 512, DefaultAvatarMaxBytes)
	if err != nil {
		t.Fatalf("ProcessAvatar(jpeg 512) failed: %v", err)
	}
	if res512.Width != 512 || res512.Height != 512 {
		t.Fatalf("expected 512x512 square, got %dx%d", res512.Width, res512.Height)
	}
	if len(res512.Data) > DefaultAvatarMaxBytes {
		t.Fatalf("expected <= %d bytes at 512px, got %d", DefaultAvatarMaxBytes, len(res512.Data))
	}
}

func TestProcessAvatarTransparentPNGAndByteCap(t *testing.T) {
	// Clean transparent PNG preserves alpha channel and PNG format.
	raw := makeTransparentTestPNG(t, 400, 400, false)
	res, err := ProcessAvatar(raw, 290, DefaultAvatarMaxBytes)
	if err != nil {
		t.Fatalf("ProcessAvatar(png) failed: %v", err)
	}
	if res.ContentType != "image/png" {
		t.Fatalf("expected image/png, got %q", res.ContentType)
	}
	if res.Width != 290 || res.Height != 290 {
		t.Fatalf("expected 290x290, got %dx%d", res.Width, res.Height)
	}
	decoded, err := png.Decode(bytes.NewReader(res.Data))
	if err != nil {
		t.Fatalf("decode output png: %v", err)
	}
	px, ok := color.NRGBAModel.Convert(decoded.At(0, 0)).(color.NRGBA)
	if !ok || px.A != 0 {
		t.Fatalf("expected top-left corner pixel to stay transparent (alpha=0), got %+v", px)
	}

	// Noisy high-entropy PNG exceeding a tight maxBytes cap auto-downscales to fit.
	noisy := makeTransparentTestPNG(t, 290, 290, true)
	resTight, err := ProcessAvatar(noisy, 290, 24000)
	if err != nil {
		t.Fatalf("ProcessAvatar(noisy png tight cap) failed: %v", err)
	}
	if resTight.ContentType != "image/png" {
		t.Fatalf("expected image/png after downscale, got %q", resTight.ContentType)
	}
	if len(resTight.Data) > 24000 {
		t.Fatalf("expected <= 24000 bytes, got %d", len(resTight.Data))
	}
}

func TestProcessAvatarValidationAndDetection(t *testing.T) {
	if _, err := ProcessAvatar(nil, 290, 102400); !errors.Is(err, ErrInvalidAvatar) {
		t.Fatalf("expected ErrInvalidAvatar on empty bytes, got %v", err)
	}
	if _, err := ProcessAvatar([]byte("not an image"), 290, 102400); !errors.Is(err, ErrInvalidAvatar) {
		t.Fatalf("expected ErrInvalidAvatar on garbage bytes, got %v", err)
	}
	if AvatarETag(nil) != "" {
		t.Fatal("expected empty ETag for nil bytes")
	}
	if got := DetectAvatarContentType(nil); got != "application/octet-stream" {
		t.Fatalf("unexpected nil content type: %q", got)
	}
	if got := DetectAvatarContentType(makeTransparentTestPNG(t, 16, 16, false)); got != "image/png" {
		t.Fatalf("expected image/png, got %q", got)
	}
	if got := DetectAvatarContentType(makeTestJPEG(t, 16, 16)); got != "image/jpeg" {
		t.Fatalf("expected image/jpeg, got %q", got)
	}
}
