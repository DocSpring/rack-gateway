package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"fmt"
	"log"
	"regexp"
	"sort"
	"strings"

	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Migrate applies the pending migrations.
func (d *Database) Migrate() error {
	if err := d.migrateAll(); err != nil {
		return fmt.Errorf("failed to initialize schema: %w", err)
	}
	return nil
}

// migrateAll applies embedded migrations in lexical order using a simple schema_migrations table.
func (d *Database) migrateAll() error {
	// Only acquire lock for non-test databases
	// Test databases have unique names (rgw_test_<timestamp>) so no concurrent migration risk
	needsLock := !strings.HasPrefix(d.dbName, "rgw_test_")

	if needsLock {
		if err := d.acquireMigrationLock(); err != nil {
			return err
		}
		defer d.releaseMigrationLock()
	}

	if err := d.createMigrationsTable(); err != nil {
		return err
	}

	applied, err := d.loadAppliedMigrations()
	if err != nil {
		return err
	}

	migrationFiles, err := loadMigrationFiles()
	if err != nil {
		return err
	}

	if err := d.applyPendingMigrations(migrationFiles, applied); err != nil {
		return err
	}

	// Run River migrations after SQL migrations complete
	if err := d.migrateRiver(context.Background()); err != nil {
		return fmt.Errorf("failed to run River migrations: %w", err)
	}

	return nil
}

func (d *Database) acquireMigrationLock() error {
	_, err := d.db.Exec(`SELECT pg_advisory_lock($1)`, AdvisoryLockMigration)
	return err
}

func (d *Database) releaseMigrationLock() {
	_, _ = d.db.Exec(`SELECT pg_advisory_unlock($1)`, AdvisoryLockMigration)
}

func (d *Database) createMigrationsTable() error {
	createSQL := `CREATE TABLE IF NOT EXISTS schema_migrations ` +
		`(version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`
	_, err := d.db.Exec(createSQL)
	return err
}

func (d *Database) loadAppliedMigrations() (map[string]bool, error) {
	applied := map[string]bool{}
	rows, err := d.db.Query(`SELECT version FROM schema_migrations`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := rows.Close(); err != nil {
			log.Printf("Failed to close rows: %v", err)
		}
	}()

	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		applied[v] = true
	}

	return applied, rows.Err()
}

// migrationName is a migration file's name: a 14-digit timestamp (the version schema_migrations records) and a
// snake_case description. scripts/check_migrations.sh checks the same in CI.
var migrationName = regexp.MustCompile(`^([0-9]{14})_[a-z0-9_]+\.sql$`)

// loadMigrationFiles lists the embedded migrations in the order they run.
func loadMigrationFiles() ([]string, error) {
	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return orderMigrations(names)
}

// orderMigrations sorts migration file names into the order they run. It refuses a badly named file and a timestamp
// used twice: only the timestamp is recorded, so a database that applied one of the two would skip the other.
func orderMigrations(names []string) ([]string, error) {
	seen := make(map[string]string, len(names))
	for _, name := range names {
		version := extractVersionFromFilename(name)
		if version == "" {
			return nil, fmt.Errorf("migration %s isn't named <YYYYMMDDHHMMSS>_snake_case.sql", name)
		}
		if other, ok := seen[version]; ok {
			return nil, fmt.Errorf("migrations %s and %s share the version %s", other, name, version)
		}
		seen[version] = name
	}
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	return sorted, nil
}

func (d *Database) applyPendingMigrations(files []string, applied map[string]bool) error {
	for _, name := range files {
		version := extractVersionFromFilename(name)
		if applied[version] {
			continue
		}

		if err := d.applyMigration(name, version); err != nil {
			return err
		}
	}
	return nil
}

// extractVersionFromFilename returns a migration file's version (its timestamp), or "" when the name isn't a
// migration's.
func extractVersionFromFilename(name string) string {
	m := migrationName.FindStringSubmatch(name)
	if m == nil {
		return ""
	}
	return m[1]
}

// migrationLockTimeout bounds how long a migration waits for a table lock. The running release keeps serving while
// `migrate` runs, and every query on a table queues behind a migration waiting to lock it, so a migration that can't
// get its lock soon fails (and the deploy stops before the promote) rather than stalling the gateway.
const migrationLockTimeout = "10s"

func (d *Database) applyMigration(name, version string) error {
	sqlBytes, err := migrationsFS.ReadFile("migrations/" + name)
	if err != nil {
		return err
	}

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}

	if _, err := tx.Exec("SET LOCAL lock_timeout = '" + migrationLockTimeout + "'"); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("migration %s: failed to set lock_timeout: %w", name, err)
	}

	if _, err := tx.Exec(string(sqlBytes)); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("migration %s failed: %w", name, err)
	}

	if err := d.recordMigration(tx, version); err != nil {
		_ = tx.Rollback()
		return err
	}

	return tx.Commit()
}

func (_ *Database) recordMigration(tx *sql.Tx, version string) error {
	_, err := tx.Exec(`INSERT INTO schema_migrations (version) VALUES ($1)`, version)
	return err
}

// removeRiver migrates River's schema all the way down, which drops its tables with the jobs queued in them, so a
// reset database doesn't run jobs queued for the old one (with IDs the new one reuses). migrateAll creates them again.
func (d *Database) removeRiver(ctx context.Context) error {
	var installed bool
	if err := d.queryRowContext(ctx, "SELECT to_regclass('river_migration') IS NOT NULL").Scan(&installed); err != nil {
		return fmt.Errorf("failed to check for River's tables: %w", err)
	}
	if !installed {
		return nil
	}
	migrator, err := rivermigrate.New(riverpgxv5.New(d.pool), nil)
	if err != nil {
		return fmt.Errorf("failed to create River migrator: %w", err)
	}
	opts := &rivermigrate.MigrateOpts{TargetVersion: -1}
	if _, err := migrator.Migrate(ctx, rivermigrate.DirectionDown, opts); err != nil {
		return fmt.Errorf("failed to remove River's tables: %w", err)
	}
	return nil
}

// migrateRiver runs River's database migrations using the rivermigrate package.
// This creates the necessary tables (river_queue, river_job, etc.) for River job processing.
func (d *Database) migrateRiver(ctx context.Context) error {
	// Create River migrator using pgxpool connection
	migrator, err := rivermigrate.New(riverpgxv5.New(d.pool), nil)
	if err != nil {
		return fmt.Errorf("failed to create River migrator: %w", err)
	}

	// Migrate to latest version (no TargetVersion means migrate all the way up)
	res, err := migrator.Migrate(ctx, rivermigrate.DirectionUp, &rivermigrate.MigrateOpts{})
	if err != nil {
		return fmt.Errorf("failed to run River migrations: %w", err)
	}

	// Log migration results if any migrations were applied (only version numbers, not full SQL)
	if len(res.Versions) > 0 {
		versionNumbers := make([]int, 0, len(res.Versions))
		for _, v := range res.Versions {
			versionNumbers = append(versionNumbers, v.Version)
		}
		log.Printf("Applied %d River migration(s): %v", len(res.Versions), versionNumbers)
	}

	return nil
}

// MigrationsFingerprint identifies the embedded migrations by their file names and contents. Tests use it to
// reuse one migrated template database until a migration changes.
func MigrationsFingerprint() (string, error) {
	names, err := loadMigrationFiles()
	if err != nil {
		return "", err
	}
	h := sha256.New()
	for _, name := range names {
		data, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return "", err
		}
		h.Write([]byte(name))
		h.Write([]byte{0})
		h.Write(data)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
