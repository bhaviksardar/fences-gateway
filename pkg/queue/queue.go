// Package queue is the on-disk queue of events waiting to be sent to the platform (spec/PROTOCOL-GATEWAY.md, Decision
// events). It numbers each event with its seq, survives restarts, and never blocks a request because it's full. Full
// (by count or by bytes), it drops routine allows first and keeps denials and approvals, and records what it dropped
// as gaps for the platform.
//
// It is a public API, imported by fences-edge at a tagged version: no gateway-only imports here.
package queue

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"

	_ "modernc.org/sqlite" // pure Go, so the gateway cross-compiles without cgo
)

// DefaultMax is how many events the queue keeps while the platform is unreachable before it drops some.
const DefaultMax = 100_000

// DefaultMaxBytes is how many bytes of events it keeps (SetMaxBytes): a small device sets less.
const DefaultMaxBytes = 256 << 20

// MaxGaps is how many gaps go with one batch.
const MaxGaps = 50

// Queue is safe for concurrent use.
type Queue struct {
	db       *sql.DB
	max      int
	maxBytes int64

	mu      sync.Mutex
	depth   int
	bytes   int64 // of the events' data
	dropped int64
	sent    int64 // the highest seq Batch has returned
}

// Gap is what the queue dropped while it was full: spec/PROTOCOL-GATEWAY.md, Gaps.
type Gap struct {
	ID      int64   `json:"id"`
	Dropped int64   `json:"dropped"`
	Routine int64   `json:"routine"`
	FirstAt float64 `json:"first_at"`
	LastAt  float64 `json:"last_at"`
}

// What Push reads of an event to know if it's routine, and when it happened.
type meta struct {
	At         float64         `json:"at"`
	Decision   string          `json:"decision"`
	ApprovalID *string         `json:"approval_id"`
	WouldHave  json.RawMessage `json:"would_have"`
	Degraded   bool            `json:"degraded"`
}

// routine: an allow with no approval, learning or fail mode involved. Dropped first when the queue is full.
func (m meta) routine() bool {
	return m.Decision == "allow" && (m.ApprovalID == nil || *m.ApprovalID == "") && !m.Degraded &&
		(len(m.WouldHave) == 0 || string(m.WouldHave) == "null")
}

// Open opens or creates the queue at path. max is how many events it keeps (DefaultMax if 0 or less).
func Open(path string, max int) (*Queue, error) {
	if max <= 0 {
		max = DefaultMax
	}
	// Created 0600 first: events can hold argument values. SQLite gives its -wal and -shm files the same mode.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("queue: %w", err)
	}
	f.Close()
	// ponytail: synchronous=NORMAL survives a crash of the process, but a power cut can lose the last few events and
	// let their seqs be reused (the platform would take them as repeats); FULL if that matters more than latency
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, fmt.Errorf("queue: %w", err)
	}
	db.SetMaxOpenConns(1) // one writer; SQLite would serialize them anyway
	q := &Queue{db: db, max: max, maxBytes: DefaultMaxBytes}
	// AUTOINCREMENT: a seq (or a gap's id) is never reused, even after the rows up to it are deleted
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY AUTOINCREMENT, data BLOB NOT NULL)`)
	if err == nil {
		err = addColumns(db)
	}
	if err == nil {
		_, err = db.Exec(`CREATE TABLE IF NOT EXISTS gaps (id INTEGER PRIMARY KEY AUTOINCREMENT, dropped INTEGER NOT NULL,
			routine INTEGER NOT NULL, first_at REAL NOT NULL, last_at REAL NOT NULL, sent INTEGER NOT NULL DEFAULT 0)`)
	}
	if err == nil {
		err = db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(LENGTH(data)), 0) FROM events`).Scan(&q.depth, &q.bytes)
	}
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("queue: %w", err)
	}
	return q, nil
}

// addColumns brings a queue file from before gaps up to date: an older event counts as not routine, so it's kept.
func addColumns(db *sql.DB) error {
	rows, err := db.Query(`SELECT name FROM pragma_table_info('events')`)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for rows.Next() {
		var name string
		rows.Scan(&name)
		have[name] = true
	}
	rows.Close()
	for _, c := range []string{"routine INTEGER NOT NULL DEFAULT 0", "at REAL NOT NULL DEFAULT 0"} {
		if name, _, _ := strings.Cut(c, " "); !have[name] {
			if _, err := db.Exec(`ALTER TABLE events ADD COLUMN ` + c); err != nil {
				return err
			}
		}
	}
	return nil
}

// Close closes the queue's database.
func (q *Queue) Close() error { return q.db.Close() }

// SetMaxBytes sets how many bytes of events the queue keeps (DefaultMaxBytes if 0 or less). Past it, it drops as it
// does past its count.
func (q *Queue) SetMaxBytes(n int64) {
	if n <= 0 {
		n = DefaultMaxBytes
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.maxBytes = n
}

// Push adds an event (a JSON object without "seq") and returns the seq it was given. If the queue is over its max
// count or bytes, events are dropped (routine allows first, then the rest, each oldest first), counted in Dropped and
// recorded as a gap.
func (q *Queue) Push(event any) (int64, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // < > & as themselves: escaped, an agent's text would take six times the space
	err := enc.Encode(event)
	data := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if err != nil || len(data) < 2 || data[0] != '{' {
		return 0, errors.New("queue: an event must be a JSON object")
	}
	var m meta
	json.Unmarshal(data, &m) // not a decision event: kept like a denial
	q.mu.Lock()
	defer q.mu.Unlock()
	res, err := q.db.Exec(`INSERT INTO events (data, routine, at) VALUES (?, ?, ?)`, data, m.routine(), m.At)
	if err != nil {
		return 0, fmt.Errorf("queue: %w", err)
	}
	seq, _ := res.LastInsertId()
	q.depth++
	q.bytes += int64(len(data))
	if q.depth > q.max || q.bytes > q.maxBytes {
		q.drop()
	}
	return seq, nil
}

// drop deletes events until the queue is within both caps, routine ones first, and adds them to the open gap. A
// failure leaves the queue over its cap until the next Push: it never fails the request. Called with mu held.
func (q *Queue) drop() {
	rows, err := q.db.Query(`SELECT seq, LENGTH(data), routine, at FROM events ORDER BY routine DESC, seq LIMIT ?`, max(q.depth-q.max, 0)+1000)
	if err != nil {
		return
	}
	var seqs []any
	var g Gap
	depth, size := q.depth, q.bytes
	for rows.Next() && (depth > q.max || size > q.maxBytes) {
		var seq, n int64
		var routine bool
		var at float64
		if rows.Scan(&seq, &n, &routine, &at) != nil {
			break
		}
		seqs = append(seqs, seq)
		depth, size = depth-1, size-n
		g.Dropped++
		if routine {
			g.Routine++
		}
		if g.Dropped == 1 || at < g.FirstAt {
			g.FirstAt = at
		}
		g.LastAt = max(g.LastAt, at)
	}
	rows.Close()
	if len(seqs) == 0 {
		return
	}
	tx, err := q.db.Begin()
	if err != nil {
		return
	}
	defer tx.Rollback()
	_, err = tx.Exec(`DELETE FROM events WHERE seq IN (?`+strings.Repeat(",?", len(seqs)-1)+`)`, seqs...)
	if err == nil { // into the newest gap no batch has carried yet, or a new one
		var res sql.Result
		res, err = tx.Exec(`UPDATE gaps SET dropped = dropped + ?, routine = routine + ?, first_at = MIN(first_at, ?), last_at = MAX(last_at, ?)
			WHERE id = (SELECT MAX(id) FROM gaps) AND sent = 0`, g.Dropped, g.Routine, g.FirstAt, g.LastAt)
		if n, _ := res.RowsAffected(); err == nil && n == 0 {
			_, err = tx.Exec(`INSERT INTO gaps (dropped, routine, first_at, last_at) VALUES (?, ?, ?, ?)`, g.Dropped, g.Routine, g.FirstAt, g.LastAt)
		}
	}
	if err == nil && tx.Commit() == nil {
		q.depth, q.bytes = depth, size
		q.dropped += g.Dropped
	}
}

// Gaps returns up to n of the oldest gaps, to send with the next batch. From now on drops go into a new gap.
func (q *Queue) Gaps(n int) ([]Gap, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	rows, err := q.db.Query(`SELECT id, dropped, routine, first_at, last_at FROM gaps ORDER BY id LIMIT ?`, n)
	if err != nil {
		return nil, fmt.Errorf("queue: %w", err)
	}
	var out []Gap
	for rows.Next() {
		var g Gap
		if err := rows.Scan(&g.ID, &g.Dropped, &g.Routine, &g.FirstAt, &g.LastAt); err != nil {
			rows.Close()
			return nil, fmt.Errorf("queue: %w", err)
		}
		out = append(out, g)
	}
	rows.Close()
	if len(out) > 0 {
		if _, err := q.db.Exec(`UPDATE gaps SET sent = 1 WHERE id <= ?`, out[len(out)-1].ID); err != nil {
			return nil, fmt.Errorf("queue: %w", err)
		}
	}
	return out, rows.Err()
}

// GapsSent deletes the gaps up to and including id: a batch carrying them was answered 200.
func (q *Queue) GapsSent(id int64) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	_, err := q.db.Exec(`DELETE FROM gaps WHERE id <= ? AND sent = 1`, id)
	if err != nil {
		return fmt.Errorf("queue: %w", err)
	}
	return nil
}

// HasGaps says whether a gap is waiting to be sent.
func (q *Queue) HasGaps() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	var n int
	q.db.QueryRow(`SELECT COUNT(*) FROM gaps`).Scan(&n)
	return n > 0
}

// Batch returns up to n of the oldest events, each with its "seq" added, ready to send as {"events": [...]}, and at
// most maxBytes of them (but always the oldest one, whatever its size).
func (q *Queue) Batch(n, maxBytes int) ([]json.RawMessage, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	rows, err := q.db.Query(`SELECT seq, data FROM events ORDER BY seq LIMIT ?`, n)
	if err != nil {
		return nil, fmt.Errorf("queue: %w", err)
	}
	defer rows.Close()
	var out []json.RawMessage
	size := 0
	for rows.Next() {
		var seq int64
		var data []byte
		if err := rows.Scan(&seq, &data); err != nil {
			return nil, fmt.Errorf("queue: %w", err)
		}
		ev := []byte(`{"seq":` + strconv.FormatInt(seq, 10))
		if !bytes.Equal(data, []byte("{}")) {
			ev = append(ev, ',')
		}
		ev = append(ev, data[1:]...)
		if size += len(ev) + 1; len(out) > 0 && size > maxBytes {
			break
		}
		out = append(out, ev)
		q.sent = max(q.sent, seq)
	}
	return out, rows.Err()
}

// Ack deletes every event up to and including seq: the platform's acked_seq. An acked_seq above the highest seq sent
// is taken as that seq, so a wrong answer can't delete events the platform never got.
func (q *Queue) Ack(seq int64) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	seq = min(seq, q.sent)
	var size int64
	if err := q.db.QueryRow(`SELECT COALESCE(SUM(LENGTH(data)), 0) FROM events WHERE seq <= ?`, seq).Scan(&size); err != nil {
		return fmt.Errorf("queue: %w", err)
	}
	res, err := q.db.Exec(`DELETE FROM events WHERE seq <= ?`, seq)
	if err != nil {
		return fmt.Errorf("queue: %w", err)
	}
	n, _ := res.RowsAffected()
	q.depth -= int(n)
	q.bytes -= size
	return nil
}

// Depth is how many events are waiting: health.queue_depth.
func (q *Queue) Depth() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.depth
}

// Dropped is how many events were dropped because the queue was full since it was opened: health.dropped_events.
func (q *Queue) Dropped() int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.dropped
}
