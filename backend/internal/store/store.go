// Package store opens the SQLite database (ncruces driver, no cgo), applies the embedded migrations and holds the
// settings. Other packages run their own queries on Store.DB.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"

	"github.com/trick77/ship/kit/migrate"
	"github.com/trick77/ship/kit/sqlitex"

	// registers the "sqlite3" database/sql driver; the SQLite build comes with it.
	_ "github.com/ncruces/go-sqlite3/driver"
)

// FileName is the database's file in the data directory. Never the product's name: a rename would start a
// deployment on an empty database next to its data.
const FileName = "app.db"

//go:embed migrations/*.sql
var migrationsFS embed.FS

// migrations is the embedded migrations directory, files at its root as kit's runner reads them.
func migrations() fs.FS {
	sub, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		panic(err) // embedded at build time; a programmer error
	}
	return sub
}

// Store is the database.
type Store struct {
	DB *sql.DB
}

// Open opens (creating if needed) the database at path, applies pending migrations and returns the store.
func Open(ctx context.Context, path string) (*Store, error) {
	// Migrations run on a pool of their own, closed before the app's opens: a failed migration must not hand its
	// connection state to the app. Their sorts spill to a file: an index over a log of millions of queries does not fit
	// in the memory the driver has, and homeguard would never start again.
	mdb, err := sql.Open("sqlite3", sqlitex.DSN(path, "_pragma=temp_store(file)", "_txlock=immediate"))
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	if err = refuseOld(ctx, mdb); err == nil {
		_, err = migrate.Up(ctx, mdb, migrations(), migrate.Options{Dialect: migrate.SQLite})
	}
	_ = mdb.Close()
	if err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	db, err := sql.Open("sqlite3", dsn(path))
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	return &Store{DB: db}, nil
}

// errOld says what to do: there is no way from the migrations of then to the one of today.
var errOld = errors.New("this database was written by version 0.8.1 or older and cannot be upgraded: " +
	"export a backup with that version, start with an empty data directory and restore it")

// refuseOld returns errOld for a database with the history that ended with 0.8.1. The migration would fail on it too,
// but only with the name of a table that exists.
func refuseOld(ctx context.Context, db *sql.DB) error {
	var found bool
	if err := db.QueryRowContext(ctx, migrate.SQLite.TableExists, migrate.Table).Scan(&found); err != nil || !found {
		return err
	}
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM `+migrate.Table+` WHERE name = '0001_init.sql')`).
		Scan(&found); err != nil {
		return err
	}
	if found {
		return errOld
	}
	return nil
}

// Close closes the pool.
func (s *Store) Close() error { return s.DB.Close() }

// dsn is kit's DSN plus _txlock=immediate (a write transaction takes the lock at BEGIN, so writers queue on the busy
// timeout instead of failing on upgrade) and temp_store in memory: a GROUP BY that spills its sorter needs no
// writable temp directory then.
func dsn(path string) string {
	return sqlitex.DSN(path, "_pragma=temp_store(memory)", "_txlock=immediate")
}
