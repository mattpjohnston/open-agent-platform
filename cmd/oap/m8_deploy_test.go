package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func TestM8DeployTemplatesHardeningAndHygiene(t *testing.T) {
	t.Parallel()
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	backstop := security.NewSecretBackstop()

	// Validate hardened systemd units.
	units := []struct {
		rel       string
		required  []string
		forbidden []string
	}{
		{
			rel: filepath.Join("deploy", "systemd", "oap-server.service"),
			required: []string{
				"[Unit]",
				"[Service]",
				"[Install]",
				"User=oap",
				"NoNewPrivileges=yes",
				"ProtectSystem=strict",
				"PrivateTmp=yes",
				"UMask=0077",
				"EnvironmentFile=",
				"oap server",
			},
			forbidden: []string{
				"RestrictSUIDSGID=yes",
			},
		},
		{
			rel: filepath.Join("deploy", "systemd", "oap-worker.service"),
			required: []string{
				"[Unit]",
				"[Service]",
				"[Install]",
				"Requires=docker.service",
				"User=oap-worker",
				"SELinuxContext=-system_u:system_r:container_runtime_t:s0",
				"ProtectSystem=strict",
				"PrivateTmp=no",
				"UMask=0077",
				"EnvironmentFile=",
				"oap doctor --require-docker",
				"oap worker",
			},
			forbidden: []string{
				"NoNewPrivileges=yes",
				"RestrictSUIDSGID=yes",
				"LockPersonality=yes",
				"RestrictAddressFamilies=",
				"ProtectKernelTunables=yes",
				"ProtectKernelModules=yes",
			},
		},
	}

	rootFS, err := os.OpenRoot(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rootFS.Close() }()

	for _, u := range units {
		raw, err := rootFS.ReadFile(u.rel)
		if err != nil {
			t.Fatalf("read %s: %v", u.rel, err)
		}
		if err := backstop.Check(raw); err != nil {
			t.Fatalf("%s tripped SecretBackstop: %v", u.rel, err)
		}
		text := string(raw)
		for _, want := range u.required {
			if !strings.Contains(text, want) {
				t.Fatalf("%s missing required directive %q", u.rel, want)
			}
		}
		var activeLines []string
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
				continue
			}
			activeLines = append(activeLines, trimmed)
		}
		activeText := strings.Join(activeLines, "\n")
		for _, bad := range u.forbidden {
			if strings.Contains(activeText, bad) {
				t.Fatalf("%s must not contain incompatible directive %q", u.rel, bad)
			}
		}
	}

	// Validate multi-stage static non-root Containerfile.
	cfRaw, err := rootFS.ReadFile(filepath.Join("deploy", "Containerfile"))
	if err != nil {
		t.Fatalf("read deploy/Containerfile: %v", err)
	}
	if err := backstop.Check(cfRaw); err != nil {
		t.Fatalf("deploy/Containerfile tripped SecretBackstop: %v", err)
	}
	cfText := string(cfRaw)
	for _, want := range []string{
		"CGO_ENABLED=0",
		"-trimpath",
		"-buildvcs=false",
		"--chown=65532:65532 /out/state /var/lib/oap",
		`VOLUME ["/var/lib/oap"]`,
		"USER nonroot:nonroot",
		"--auth-token-env",
		"--worker-auth-token-env",
		`ENTRYPOINT ["/usr/local/bin/oap"]`,
	} {
		if !strings.Contains(cfText, want) {
			t.Fatalf("deploy/Containerfile missing required clause %q", want)
		}
	}

	// Validate deploy/README.md exists and contains zero secrets.
	readmeRaw, err := rootFS.ReadFile(filepath.Join("deploy", "README.md"))
	if err != nil {
		t.Fatalf("read deploy/README.md: %v", err)
	}
	if err := backstop.Check(readmeRaw); err != nil {
		t.Fatalf("deploy/README.md tripped SecretBackstop: %v", err)
	}
}
