package web

import (
	"io/fs"
	"testing"
)

func TestAssetsReturnsEmbeddedDistFS(t *testing.T) {
	assets, err := Assets()
	if err != nil {
		t.Fatalf("Assets() returned error: %v", err)
	}
	entries, err := fs.ReadDir(assets, ".")
	if err != nil {
		t.Fatalf("ReadDir on embedded assets failed: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("expected at least one embedded entry in web/dist")
	}
}
