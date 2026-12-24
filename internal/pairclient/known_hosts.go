package pairclient

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const oapKnownHostsFile = "oap_known_hosts.json"

// KnownHost stores non-secret outbound connection metadata for a paired remote OAP host
// so `oap worker --server pair://<host-eid>` reconnects across restarts without re-entering flags.
type KnownHost struct {
	HostEID     string   `json:"host_eid"`
	Label       string   `json:"label,omitempty"`
	Scope       string   `json:"granted_scope"`
	RelayURL    string   `json:"relay_url,omitempty"`
	DirectAddrs []string `json:"direct_addrs,omitempty"`
}

type oapKnownHostsDoc struct {
	Version int         `json:"version"`
	Hosts   []KnownHost `json:"hosts"`
}

// SaveKnownHost atomically persists outbound host metadata with 0600 permissions inside stateDir.
func SaveKnownHost(stateDir string, host KnownHost) error {
	if strings.TrimSpace(stateDir) == "" || strings.TrimSpace(host.HostEID) == "" {
		return nil
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("create known hosts dir: %w", err)
	}
	path := filepath.Join(stateDir, oapKnownHostsFile)
	existing := loadKnownHostsMap(path)
	existing[strings.ToLower(strings.TrimSpace(host.HostEID))] = host

	doc := oapKnownHostsDoc{
		Version: 1,
		Hosts:   make([]KnownHost, 0, len(existing)),
	}
	for _, rec := range existing {
		doc.Hosts = append(doc.Hosts, rec)
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write temp known hosts: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("publish known hosts: %w", err)
	}
	return nil
}

// LookupKnownHost searches OAP's oap_known_hosts.json and pair-helper's known_hosts.json
// (both symlink-safe 0600) for outbound connection metadata matching hostEID.
func LookupKnownHost(stateDir, hostEID string) (KnownHost, bool) {
	if strings.TrimSpace(stateDir) == "" || strings.TrimSpace(hostEID) == "" {
		return KnownHost{}, false
	}
	target := strings.ToLower(strings.TrimSpace(hostEID))
	for _, fileName := range []string{oapKnownHostsFile, "known_hosts.json"} {
		hosts := loadKnownHostsMap(filepath.Join(stateDir, fileName))
		if rec, ok := hosts[target]; ok {
			return rec, true
		}
	}
	return KnownHost{}, false
}

func loadKnownHostsMap(path string) map[string]KnownHost {
	out := make(map[string]KnownHost)
	raw, err := readVerified0600File(path)
	if err != nil {
		return out
	}
	var doc oapKnownHostsDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return out
	}
	for _, h := range doc.Hosts {
		key := strings.ToLower(strings.TrimSpace(h.HostEID))
		if key != "" {
			out[key] = h
		}
	}
	return out
}
