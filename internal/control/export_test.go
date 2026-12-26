package control

import (
	"os"
	"path/filepath"
	"sync"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

// emptyTestDB holds a new database file. Building the schema takes about 0.2s under the race
// detector, and doing it in every parallel test overran the store's 10s open limit on busy machines.
var emptyTestDB = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "oap-control-db-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	st, err := store.OpenSQLite(dir, nil)
	if err != nil {
		return nil, err
	}
	if err := st.Close(); err != nil {
		return nil, err
	}
	return os.ReadFile(filepath.Join(dir, "oap.db"))
})

// OpenTestSQLite opens a store in an empty directory, starting from a copy of emptyTestDB.
func OpenTestSQLite(dir string, backstop *security.SecretBackstop) (*store.SQLiteStore, error) {
	db, err := emptyTestDB()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "oap.db"), db, 0o600); err != nil {
		return nil, err
	}
	return store.OpenSQLite(dir, backstop)
}
