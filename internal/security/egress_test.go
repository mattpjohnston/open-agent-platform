package security_test

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func TestVerifyWorkspaceNoSymlinkEscape(t *testing.T) {
	t.Run("allows clean workspace and internal symlinks", func(t *testing.T) {
		root := t.TempDir()
		sub := filepath.Join(root, "sub")
		if err := os.MkdirAll(sub, 0o750); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(sub, "real.txt")
		if err := os.WriteFile(target, []byte("ok"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("sub/real.txt", filepath.Join(root, "link-rel")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../sub/real.txt", filepath.Join(sub, "nested", "to-sub")); err == nil {
			t.Fatal("expected missing dir")
		}
		if err := os.Symlink(target, filepath.Join(root, "link-abs")); err != nil {
			t.Fatal(err)
		}
		targetDir := filepath.Join(root, "targetdir")
		if err := os.MkdirAll(filepath.Join(targetDir, "sub"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(targetDir, "file.txt"), []byte("ok"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("targetdir", filepath.Join(root, "link")); err != nil {
			t.Fatal(err)
		}
		if err := security.VerifyWorkspaceNoSymlinkEscape(root); err != nil {
			t.Fatalf("expected valid internal symlinks to pass, got %v", err)
		}
		if err := security.VerifyPathWithinRoot(root, "link-rel"); err != nil {
			t.Fatalf("VerifyPathWithinRoot failed: %v", err)
		}
		if err := security.VerifyPathWithinRoot(root, "link/sub/../../link/file.txt"); err != nil {
			t.Fatalf("VerifyPathWithinRoot false loop on valid revisit: %v", err)
		}
	})

	t.Run("rejects relative escaping symlink", func(t *testing.T) {
		parent := t.TempDir()
		root := filepath.Join(parent, "ws")
		outside := filepath.Join(parent, "secret.txt")
		if err := os.MkdirAll(root, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(outside, []byte("host-secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../secret.txt", filepath.Join(root, "escape")); err != nil {
			t.Fatal(err)
		}
		err := security.VerifyWorkspaceNoSymlinkEscape(root)
		if !errors.Is(err, security.ErrSymlinkEscape) {
			t.Fatalf("expected ErrSymlinkEscape, got %v", err)
		}
	})

	t.Run("rejects absolute escaping symlink", func(t *testing.T) {
		parent := t.TempDir()
		root := filepath.Join(parent, "ws")
		outside := filepath.Join(parent, "outside.txt")
		if err := os.MkdirAll(root, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(outside, []byte("host-secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(root, "abs-escape")); err != nil {
			t.Fatal(err)
		}
		err := security.VerifyWorkspaceNoSymlinkEscape(root)
		if !errors.Is(err, security.ErrSymlinkEscape) {
			t.Fatalf("expected ErrSymlinkEscape, got %v", err)
		}
	})

	t.Run("rejects broken symlink", func(t *testing.T) {
		root := t.TempDir()
		if err := os.Symlink("does-not-exist.txt", filepath.Join(root, "dangling")); err != nil {
			t.Fatal(err)
		}
		err := security.VerifyWorkspaceNoSymlinkEscape(root)
		if !errors.Is(err, security.ErrSymlinkEscape) {
			t.Fatalf("expected ErrSymlinkEscape for broken symlink, got %v", err)
		}
	})

	t.Run("rejects self and mutual symlink loops", func(t *testing.T) {
		root := t.TempDir()
		if err := os.Symlink("a", filepath.Join(root, "b")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("b", filepath.Join(root, "a")); err != nil {
			t.Fatal(err)
		}
		err := security.VerifyWorkspaceNoSymlinkEscape(root)
		if !errors.Is(err, security.ErrSymlinkEscape) {
			t.Fatalf("expected ErrSymlinkEscape for symlink loop, got %v", err)
		}
	})

	t.Run("rejects intermediate escaping symlink returning into root via external hop", func(t *testing.T) {
		parent := t.TempDir()
		root := filepath.Join(parent, "ws")
		outsideDir := filepath.Join(parent, "outside")
		if err := os.MkdirAll(root, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outsideDir, 0o750); err != nil {
			t.Fatal(err)
		}
		insideFile := filepath.Join(root, "inside.txt")
		if err := os.WriteFile(insideFile, []byte("ok"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Bounce through outsideDir/back -> insideFile.
		if err := os.Symlink(insideFile, filepath.Join(outsideDir, "back")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../outside/back", filepath.Join(root, "bounce")); err != nil {
			t.Fatal(err)
		}
		err := security.VerifyWorkspaceNoSymlinkEscape(root)
		if !errors.Is(err, security.ErrSymlinkEscape) {
			t.Fatalf("expected ErrSymlinkEscape for intermediate escape, got %v", err)
		}
	})

	t.Run("rejects intermediate escaping relative .. segments returning into root", func(t *testing.T) {
		parent := t.TempDir()
		root := filepath.Join(parent, "ws")
		sub := filepath.Join(root, "sub")
		outside := filepath.Join(parent, "outside")
		if err := os.MkdirAll(sub, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outside, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "target.txt"), []byte("ok"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../../outside/../ws/target.txt", filepath.Join(sub, "tricky")); err != nil {
			t.Fatal(err)
		}
		err := security.VerifyWorkspaceNoSymlinkEscape(root)
		if !errors.Is(err, security.ErrSymlinkEscape) {
			t.Fatalf("expected ErrSymlinkEscape for tricky relative .. escape, got %v", err)
		}
	})
}

func TestCanaryScanAndValueFreeErrors(t *testing.T) {
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatalf("GenerateCanary failed: %v", err)
	}
	if !strings.HasPrefix(canary.Token(), "oap_canary_") {
		t.Fatalf("unexpected canary token prefix")
	}
	if strings.Contains(fmt.Sprint(canary), canary.Token()) || strings.Contains(fmt.Sprintf("%#v", canary), canary.Token()) {
		t.Fatal("Canary String/GoString leaked token value")
	}

	raw := []byte(canary.Token())
	payloads := map[string][]byte{
		"raw":                       append([]byte("leak: "), raw...),
		"base64_std":                []byte(base64.StdEncoding.EncodeToString(raw)),
		"base64_raw_std":            []byte(base64.RawStdEncoding.EncodeToString(raw)),
		"base64_url":                []byte(base64.URLEncoding.EncodeToString(raw)),
		"base64_raw_url":            []byte(base64.RawURLEncoding.EncodeToString(raw)),
		"embedded_b64":              []byte("wrap " + base64.StdEncoding.EncodeToString(append([]byte("hdr="), raw...))),
		"percent":                   []byte("q=" + url.QueryEscape(canary.Token())),
		"unicode_escape":            []byte(`\u006f` + strings.TrimPrefix(canary.Token(), "o")),
		"unicode_escape_in_nonjson": []byte("HTTP 200 OK\n{\"x\":\"\\u006f" + strings.TrimPrefix(canary.Token(), "o") + "\"}"),
	}

	for name, body := range payloads {
		t.Run(name, func(t *testing.T) {
			scanErr := canary.Scan(body)
			if !errors.Is(scanErr, security.ErrCanaryLeak) {
				t.Fatalf("expected ErrCanaryLeak for %s, got %v", name, scanErr)
			}
			if strings.Contains(scanErr.Error(), canary.Token()) {
				t.Fatalf("canary error leaked raw canary token: %q", scanErr.Error())
			}
		})
	}

	if err := canary.Scan([]byte("completely clean log output")); err != nil {
		t.Fatalf("unexpected error on clean output: %v", err)
	}
}
