// Package codes finds the sign-in codes Ente is waiting for, for one email.
//
// Ente (museum) keeps them in its otts table, keyed by a keyed hash of the
// email. With no SMTP server museum never sends them; this is how people get
// them instead.
package codes

import (
	"context"
	"database/sql"
	"encoding/base64"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" driver
	"golang.org/x/crypto/blake2b"
)

// Code is one code waiting in Ente.
type Code struct {
	Value string
	// App is Ente's app the code is for (photos, auth, locker…).
	App     string
	Expires time.Time
}

// Store reads the codes waiting for an email hash.
type Store interface {
	Waiting(ctx context.Context, emailHash string, now time.Time) ([]Code, error)
}

// Normalize is museum's NormalizeEmail (pkg/utils/email).
func Normalize(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// Hash is museum's crypto.GetHash: keyed BLAKE2b-256, standard base64.
func Hash(email string, key []byte) (string, error) {
	h, err := blake2b.New256(key)
	if err != nil {
		return "", err
	}
	h.Write([]byte(email))
	return base64.StdEncoding.EncodeToString(h.Sum(nil)), nil
}

// Postgres reads Ente's database.
type Postgres struct{ db *sql.DB }

// Open connects lazily: the page starts even while Postgres is away.
func Open(dsn string) (*Postgres, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(1)
	db.SetConnMaxIdleTime(5 * time.Minute)
	return &Postgres{db: db}, nil
}

// Close closes the pool.
func (p *Postgres) Close() error { return p.db.Close() }

// Waiting returns the newest codes that have not expired. Expiry is in
// microseconds, like everything time-related in museum.
func (p *Postgres) Waiting(ctx context.Context, emailHash string, now time.Time) ([]Code, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := p.db.QueryContext(ctx,
		`SELECT ott, app::text, expiration_time FROM otts
		 WHERE email_hash = $1 AND expiration_time > $2
		 ORDER BY creation_time DESC LIMIT 5`,
		emailHash, now.UnixMicro())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Code
	for rows.Next() {
		var c Code
		var expires int64
		if err := rows.Scan(&c.Value, &c.App, &expires); err != nil {
			return nil, err
		}
		c.Expires = time.UnixMicro(expires)
		out = append(out, c)
	}
	return out, rows.Err()
}
