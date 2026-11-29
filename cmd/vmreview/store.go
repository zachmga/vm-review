package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/driver"
)

const defaultDB = ".vmreview/checkpoints.sqlite3"

// leaseSeconds bounds how long an interrupted relay request blocks a retry.
const leaseSeconds = 180

const schema = `
CREATE TABLE IF NOT EXISTS packets (id TEXT PRIMARY KEY, host TEXT NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS relay_requests (
	host TEXT NOT NULL, request_id TEXT NOT NULL, parent TEXT,
	focus TEXT NOT NULL, result_id TEXT, owner TEXT, lease_until REAL,
	PRIMARY KEY(host, request_id)
);
CREATE TABLE IF NOT EXISTS memory_entries (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	host TEXT NOT NULL,
	topic TEXT NOT NULL,
	summary TEXT NOT NULL,
	checkpoint_id TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_memory_host_topic ON memory_entries(host, topic, id DESC);`

type store struct {
	db   *sql.DB
	host string
}

func newID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// openStore opens or creates a checkpoint database. Databases written by the Python controller remain readable.
func openStore(path, host string) (*store, error) {
	if path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
	}
	db, err := driver.Open(path, func(c *sqlite3.Conn) error { return c.Exec("PRAGMA busy_timeout=5000") })
	if err != nil {
		return nil, err
	}
	// One connection keeps the footprint small; transactions below never query outside their tx.
	db.SetMaxOpenConns(1)
	if _, err = db.Exec(schema); err == nil {
		err = migrate(db)
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	return &store{db, host}, nil
}

// migrate adds the options column that records supervisor-selected checks for idempotent retries.
func migrate(db *sql.DB) error {
	rows, err := db.Query("SELECT name FROM pragma_table_info('relay_requests')")
	if err != nil {
		return err
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return err
		}
		names = append(names, n)
	}
	rows.Close()
	if slices.Contains(names, "options") {
		return nil
	}
	_, err = db.Exec("ALTER TABLE relay_requests ADD COLUMN options TEXT NOT NULL DEFAULT ''")
	return err
}

func (s *store) close() error { return s.db.Close() }

type querier interface {
	QueryRow(string, ...any) *sql.Row
}

func (s *store) loadWith(q querier, key string) (Packet, error) {
	var p Packet
	var body string
	err := q.QueryRow("SELECT body FROM packets WHERE id=? AND host=?", key, s.host).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return p, fail("Checkpoint unavailable for this SSH alias and database.")
	}
	if err != nil {
		return p, err
	}
	return p, json.Unmarshal([]byte(body), &p)
}

func (s *store) load(key string) (Packet, error) { return s.loadWith(s.db, key) }

// insert stamps the ID, parent link and time, then writes in the caller's transaction.
func (s *store) insert(tx *sql.Tx, p *Packet, parent *Packet) error {
	p.ID = newID()
	p.After = nil
	if parent != nil {
		id := parent.ID
		p.After = &id
	}
	p.Time = time.Now().UTC().Format("2006-01-02T15:04:05.000000+00:00")
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO packets(id, host, body) VALUES (?, ?, ?)", p.ID, s.host, string(body))
	return err
}

func (s *store) save(p *Packet, parent *Packet) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.insert(tx, p, parent); err != nil {
		return err
	}
	return tx.Commit()
}

var requestPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// relay runs supervisor requests exactly once per (host, request_id), surviving restarts.
type relay struct {
	s      *store
	worker func() (model, error)
	fetch  collector
	now    func() time.Time
}

func newRelay(s *store, worker func() (model, error), fetch collector) *relay {
	return &relay{s: s, worker: worker, fetch: fetch, now: time.Now}
}

// request is one supervisor instruction. Checks and SkipNote are optional cost controls.
type request struct {
	ID       string
	Parent   *string
	Focus    string
	Checks   []string
	SkipNote bool
}

func (r *relay) run(ctx context.Context, req request) (Packet, error) {
	if !requestPattern.MatchString(req.ID) {
		return Packet{}, fail("Use 1 to 64 letters, digits, underscores or hyphens for request_id.")
	}
	focus, err := short(req.Focus, 240, false)
	if err != nil {
		return Packet{}, err
	}
	if req.Checks != nil {
		if err := validChecks(req.Checks); err != nil {
			return Packet{}, err
		}
	}
	optionKey := ""
	if req.Checks != nil || req.SkipNote {
		raw, _ := json.Marshal(map[string]any{"checks": req.Checks, "skip_note": req.SkipNote})
		optionKey = string(raw)
	}
	var previous *Packet
	if req.Parent != nil {
		p, err := r.s.load(*req.Parent)
		if err != nil {
			return Packet{}, err
		}
		previous = &p
	}
	owner := newID()
	done, err := r.claim(req.ID, req.Parent, focus, optionKey, owner)
	if err != nil {
		return Packet{}, err
	}
	if done != "" {
		return r.s.load(done)
	}
	release := func() {
		r.s.db.Exec("UPDATE relay_requests SET owner=NULL, lease_until=NULL WHERE host=? AND request_id=? AND owner=?",
			r.s.host, req.ID, owner)
	}
	// Provider and SSH calls run outside any database transaction.
	objective := focus
	if previous != nil {
		objective = previous.Objective
	}
	p, m, err := round(ctx, r.worker, r.fetch, previous, objective, focus,
		options{Checks: req.Checks, SkipNote: req.SkipNote})
	if err != nil {
		release()
		return Packet{}, err
	}
	if m != nil {
		u := m.usage()
		p.Worker = &u
	}
	if err := r.commit(req.ID, owner, &p, previous); err != nil {
		release()
		return Packet{}, err
	}
	return r.s.load(p.ID)
}

func validChecks(checks []string) error {
	if len(checks) == 0 || len(checks) > 3 {
		return fail("checks must name 1 to 3 of inventory, packages, static")
	}
	for i, c := range checks {
		if _, ok := descriptions[c]; !ok || slices.Contains(checks[:i], c) {
			return fail("checks must name 1 to 3 of inventory, packages, static")
		}
	}
	return nil
}

func (r *relay) claim(id string, parent *string, focus, optionKey, owner string) (string, error) {
	tx, err := r.s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`INSERT INTO relay_requests(host, request_id, parent, focus, options) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(host, request_id) DO NOTHING`, r.s.host, id, parent, focus, optionKey)
	if err != nil {
		return "", err
	}
	var savedParent, result sql.NullString
	var savedFocus, savedOptions string
	err = tx.QueryRow("SELECT parent, focus, options, result_id FROM relay_requests WHERE host=? AND request_id=?",
		r.s.host, id).Scan(&savedParent, &savedFocus, &savedOptions, &result)
	if err != nil {
		return "", err
	}
	if savedFocus != focus || savedOptions != optionKey || savedParent.Valid != (parent != nil) ||
		(parent != nil && savedParent.String != *parent) {
		return "", fail("This request_id already has different instructions.")
	}
	if result.Valid {
		return result.String, tx.Commit()
	}
	now := float64(r.now().UnixMicro()) / 1e6
	res, err := tx.Exec(`UPDATE relay_requests SET owner=?, lease_until=?
		WHERE host=? AND request_id=? AND (owner IS NULL OR lease_until<=?)`, owner, now+leaseSeconds, r.s.host, id, now)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "", fail("This request is running. Retry the same request_id later.")
	}
	return "", tx.Commit()
}

// commit stores the checkpoint and links it to the request in one transaction.
func (r *relay) commit(id, owner string, p *Packet, previous *Packet) error {
	tx, err := r.s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := r.s.insert(tx, p, previous); err != nil {
		return err
	}
	res, err := tx.Exec(`UPDATE relay_requests SET result_id=?, owner=NULL, lease_until=NULL
		WHERE host=? AND request_id=? AND owner=?`, p.ID, r.s.host, id, owner)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fail("Another worker reclaimed this request. Retry the same request_id.")
	}
	return tx.Commit()
}
