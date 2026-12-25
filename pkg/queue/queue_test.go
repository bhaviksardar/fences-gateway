package queue

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bhaviksardar/fences-gateway/pkg/decisions"
)

func TestQueue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.db")
	q, err := Open(path, 5)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.Push("not an object"); err == nil {
		t.Error("a non-object event must be refused")
	}
	for i := 1; i <= 3; i++ {
		if seq, err := q.Push(decisions.Event{On: "mcp", Decision: "allow"}); err != nil || seq != int64(i) {
			t.Fatalf("seq %d, %v; want %d", seq, err, i)
		}
	}
	q.Push(struct{}{})
	batch, _ := q.Batch(10, 1<<20)
	var first, last map[string]any
	json.Unmarshal(batch[0], &first)
	json.Unmarshal(batch[3], &last)
	if len(batch) != 4 || first["seq"] != 1.0 || first["decision"] != "allow" || last["seq"] != 4.0 || len(last) != 1 {
		t.Fatalf("batch: %s", batch)
	}

	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("queue file mode %v, want 0600", info.Mode().Perm())
	}
	q.Push(struct{}{}) // seq 5, never sent: an ack past what was sent can't delete it
	q.Ack(99)
	if q.Depth() != 1 {
		t.Fatalf("ack past the batch deleted unsent events: depth %d", q.Depth())
	}

	// Acked events go, and their seqs are never given out again, even after a restart
	q.Batch(10, 1<<20)
	q.Ack(5)
	q.Close()
	q, _ = Open(path, 5)
	if seq, _ := q.Push(struct{}{}); seq != 6 || q.Depth() != 1 {
		t.Fatalf("after ack and restart: seq %d, depth %d; want 6, 1", seq, q.Depth())
	}

	// Over the max, the oldest are dropped and counted; pushing never fails because the queue is full
	for i := 0; i < 7; i++ {
		if _, err := q.Push(struct{}{}); err != nil {
			t.Fatal(err)
		}
	}
	batch, _ = q.Batch(10, 1<<20)
	json.Unmarshal(batch[0], &first)
	if q.Depth() != 5 || q.Dropped() != 3 || len(batch) != 5 || first["seq"] != 9.0 {
		t.Fatalf("depth %d, dropped %d, oldest %v", q.Depth(), q.Dropped(), first["seq"])
	}

	// Concurrent pushes each get their own seq
	var wg sync.WaitGroup
	seen := sync.Map{}
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			seq, err := q.Push(struct{}{})
			if _, dup := seen.LoadOrStore(seq, true); dup || err != nil {
				t.Errorf("seq %d: dup %v, %v", seq, dup, err)
			}
		}()
	}
	wg.Wait()
	q.Close()
}

func TestBatchBytes(t *testing.T) {
	q, _ := Open(filepath.Join(t.TempDir(), "e.db"), 0)
	defer q.Close()
	big := map[string]string{"x": strings.Repeat("a", 1000)}
	for i := 0; i < 10; i++ {
		q.Push(big)
	}
	if b, _ := q.Batch(500, 3500); len(b) != 3 {
		t.Errorf("3,500 bytes holds 3 events of ~1 KB, got %d", len(b))
	}
	if b, _ := q.Batch(500, 10); len(b) != 1 {
		t.Errorf("the oldest event always goes, whatever its size: got %d", len(b))
	}
	q.Ack(99) // the batches above returned seqs 1-3, so only those can go
	if q.Depth() != 7 {
		t.Errorf("an ack can't reach past what Batch returned: depth %d, want 7", q.Depth())
	}
}

// An agent's text is queued as itself: HTML-escaped, each < would take six bytes of the queue and the batch.
func TestNoHTMLEscaping(t *testing.T) {
	q, err := Open(filepath.Join(t.TempDir(), "q.db"), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	q.Push(map[string]string{"target": "<a & b>"})
	batch, _ := q.Batch(1, 1<<20)
	if len(batch) != 1 || !bytes.Contains(batch[0], []byte(`"<a & b>"`)) {
		t.Errorf("queued as %s", batch)
	}
}

// Full, it drops routine allows first and keeps denials and approvals, then the oldest of the rest; what it dropped is
// one gap until a batch carries it.
func TestFullKeepsWhatMatters(t *testing.T) {
	q, _ := Open(filepath.Join(t.TempDir(), "q.db"), 4)
	defer q.Close()
	id := "ap_1"
	keep := []decisions.Event{{Decision: "deny", At: 1}, {Decision: "allow", ApprovalID: &id, At: 2}, {Decision: "allow", Degraded: true, At: 3}}
	for _, e := range keep {
		q.Push(e)
	}
	for i := 0; i < 5; i++ { // routine: the first to go
		q.Push(decisions.Event{Decision: "allow", At: float64(10 + i)})
	}
	batch, _ := q.Batch(10, 1<<20)
	got := []string{}
	for _, b := range batch {
		var e map[string]any
		json.Unmarshal(b, &e)
		got = append(got, fmt.Sprintf("%v %v", e["decision"], e["at"]))
	}
	if fmt.Sprint(got) != "[deny 1 allow 2 allow 3 allow 14]" || q.Dropped() != 4 {
		t.Fatalf("kept %v, dropped %d", got, q.Dropped())
	}
	gaps, _ := q.Gaps(MaxGaps)
	if len(gaps) != 1 || gaps[0] != (Gap{ID: 1, Dropped: 4, Routine: 4, FirstAt: 10, LastAt: 13}) {
		t.Fatalf("gaps %+v", gaps)
	}
	// Carried: the next drops start a new gap. No routine left: the oldest of the rest go
	for i := 0; i < 3; i++ {
		q.Push(decisions.Event{Decision: "deny", At: float64(20 + i)})
	}
	gaps, _ = q.Gaps(MaxGaps)
	if len(gaps) != 2 || gaps[1].Dropped != 3 || gaps[1].Routine != 1 || gaps[1].FirstAt != 1 || gaps[1].LastAt != 14 {
		t.Fatalf("second gap %+v", gaps)
	}
	q.GapsSent(gaps[1].ID)
	if q.HasGaps() {
		t.Fatal("sent: gone")
	}
}

// Capped by bytes as well as count, for a small device's disk; the count survives a restart.
func TestByteCap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "q.db")
	q, _ := Open(path, 0)
	q.SetMaxBytes(10_000)
	big := strings.Repeat("x", 900)
	for i := 0; i < 30; i++ {
		q.Push(map[string]any{"decision": "allow", "target": big})
	}
	if q.Depth() > 11 || q.Depth() < 9 || q.Dropped() < 19 {
		t.Fatalf("depth %d, dropped %d", q.Depth(), q.Dropped())
	}
	depth := q.Depth()
	q.Close()
	q, _ = Open(path, 0)
	defer q.Close()
	q.SetMaxBytes(10_000)
	q.Push(map[string]any{"decision": "allow", "target": big})
	if q.Depth() != depth || !q.HasGaps() {
		t.Fatalf("after a restart: depth %d, want %d", q.Depth(), depth)
	}
}

// A queue file from before gaps opens, keeps its events (as not routine) and their seqs.
func TestUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "q.db")
	db, _ := sql.Open("sqlite", "file:"+path)
	db.Exec(`CREATE TABLE events (seq INTEGER PRIMARY KEY AUTOINCREMENT, data BLOB NOT NULL)`)
	db.Exec(`INSERT INTO events (data) VALUES ('{"decision":"allow"}'), ('{"decision":"allow"}')`)
	db.Close()
	q, err := Open(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	if seq, _ := q.Push(decisions.Event{Decision: "allow"}); seq != 3 || q.Depth() != 2 {
		t.Fatalf("seq %d depth %d", seq, q.Depth())
	}
	batch, _ := q.Batch(10, 1<<20)
	var first map[string]any
	json.Unmarshal(batch[0], &first)
	if first["seq"] != 1.0 { // the new routine one went, not the old ones
		t.Fatalf("kept %s", batch)
	}
}

// Killed mid-send (a batch out, no answer): every event is still there after a restart, sent again with the same seqs,
// so the platform stores each once.
func TestKilledMidSend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "q.db")
	q, _ := Open(path, 0)
	for i := 0; i < 5; i++ {
		q.Push(decisions.Event{Decision: "deny"})
	}
	first, _ := q.Batch(10, 1<<20)
	q.Close() // no Ack: the process died before the answer
	q, _ = Open(path, 0)
	defer q.Close()
	again, _ := q.Batch(10, 1<<20)
	if len(again) != 5 || string(again[0]) != string(first[0]) || string(again[4]) != string(first[4]) {
		t.Fatalf("resent %d", len(again))
	}
}
