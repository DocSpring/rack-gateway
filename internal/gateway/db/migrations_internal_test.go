package db

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEmbeddedMigrationsAreNamedAndOrdered(t *testing.T) {
	t.Parallel()

	names, err := loadMigrationFiles()
	require.NoError(t, err)
	require.NotEmpty(t, names)
	assert.IsIncreasing(t, names)
}

func TestOrderMigrationsSortsByTimestamp(t *testing.T) {
	t.Parallel()

	names, err := orderMigrations([]string{"20261201000000_b.sql", "20251008173101_a.sql"})
	require.NoError(t, err)
	assert.Equal(t, []string{"20251008173101_a.sql", "20261201000000_b.sql"}, names)
}

func TestOrderMigrationsRefusesASharedTimestamp(t *testing.T) {
	t.Parallel()

	_, err := orderMigrations([]string{"20261201000000_device_keys.sql", "20261201000000_other.sql"})
	require.EqualError(t, err,
		"migrations 20261201000000_device_keys.sql and 20261201000000_other.sql share the version 20261201000000")
}

func TestOrderMigrationsRefusesABadName(t *testing.T) {
	t.Parallel()

	for _, name := range []string{
		"2026120100000_short.sql",
		"20261201000000-dash.sql",
		"20261201000000_Upper.sql",
		"20261201000000_.sql",
		"20261201000000_notes.txt",
	} {
		_, err := orderMigrations([]string{name})
		require.EqualError(t, err, "migration "+name+" isn't named <YYYYMMDDHHMMSS>_snake_case.sql", name)
	}
}

func TestExtractVersionFromFilename(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "20261201010000", extractVersionFromFilename("20261201010000_mobile_logins.sql"))
	assert.Empty(t, extractVersionFromFilename("mobile_logins.sql"))
}
