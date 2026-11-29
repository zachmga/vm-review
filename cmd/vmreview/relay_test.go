package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"vmreview/internal/evidence"
)

func count(t *testing.T, db *sql.DB, query string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPendingRequestRetriesWithoutDuplicateCommit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.sqlite3")
	s, err := openStore(path, "vm")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	made := 0
	factory := func() (model, error) {
		made++
		if made == 1 {
			return nil, errors.New("offline")
		}
		return &fixtureModel{}, nil
	}
	r := newRelay(s, factory, fixtureFacts)
	if _, err := r.run(bg, request{ID: "first", Focus: "Check packages"}); err == nil || err.Error() != "offline" {
		t.Fatalf("first: %v", err)
	}
	if _, err := r.run(bg, request{ID: "first", Focus: "Check inventory"}); err == nil || !strings.Contains(err.Error(), "different instructions") {
		t.Fatalf("changed focus: %v", err)
	}
	if _, err := r.run(bg, request{ID: "first", Focus: "Check packages", SkipNote: true}); err == nil || !strings.Contains(err.Error(), "different instructions") {
		t.Fatalf("changed options: %v", err)
	}
	p, err := r.run(bg, request{ID: "first", Focus: "Check packages"})
	if err != nil {
		t.Fatal(err)
	}
	again, err := r.run(bg, request{ID: "first", Focus: "Check packages"})
	if err != nil || !reflect.DeepEqual(p, again) || made != 2 {
		t.Fatalf("replay: %v made=%d", err, made)
	}
	if n := count(t, s.db, "SELECT COUNT(*) FROM packets"); n != 1 {
		t.Fatalf("%d packets", n)
	}
	other, _ := openStore(path, "another-vm")
	defer other.close()
	if _, err := other.load(p.ID); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("host scoping: %v", err)
	}
	if _, err := r.run(bg, request{ID: "bad id", Focus: "x"}); err == nil {
		t.Fatal("accepted a bad request ID")
	}
	if _, err := r.run(bg, request{ID: "orphan", Focus: "x", Parent: &[]string{"missing"}[0]}); err == nil {
		t.Fatal("accepted a missing parent")
	}
}

func TestActiveClaimAndCrashRecovery(t *testing.T) {
	s, _ := openStore(filepath.Join(t.TempDir(), "relay.sqlite3"), "vm")
	defer s.close()
	r := newRelay(s, newFixture, fixtureFacts)
	s.db.Exec("INSERT INTO relay_requests(host,request_id,focus,owner,lease_until) VALUES ('vm','job','Audit','earlier',9999999999)")
	if _, err := r.run(bg, request{ID: "job", Focus: "Audit"}); err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("active claim: %v", err)
	}
	s.db.Exec("UPDATE relay_requests SET lease_until=0")
	p, err := r.run(bg, request{ID: "job", Focus: "Audit"})
	if err != nil {
		t.Fatal(err)
	}
	var result string
	var owner sql.NullString
	s.db.QueryRow("SELECT result_id, owner FROM relay_requests").Scan(&result, &owner)
	if result != p.ID || owner.Valid {
		t.Fatalf("link %s %v", result, owner)
	}
}

// A request cancelled mid-round releases its lease so a retry can proceed at once.
func TestCancelledRoundReleasesLease(t *testing.T) {
	s, _ := openStore(filepath.Join(t.TempDir(), "relay.sqlite3"), "vm")
	defer s.close()
	ctx, cancel := context.WithCancel(bg)
	fetch := func(ctx context.Context, checks []string) (evidence.Facts, error) { cancel(); return nil, ctx.Err() }
	r := newRelay(s, newFixture, fetch)
	if _, err := r.run(ctx, request{ID: "job", Focus: "Audit"}); err == nil {
		t.Fatal("expected cancellation")
	}
	r.fetch = fixtureFacts
	if _, err := r.run(bg, request{ID: "job", Focus: "Audit"}); err != nil {
		t.Fatal(err)
	}
}

// Databases written by the earlier Python controller stay readable, and the relay table gains its new column.
func TestPythonDatabaseCompatibility(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.sqlite3")
	s, _ := openStore(path, "vm")
	s.db.Exec("DROP TABLE relay_requests")
	s.db.Exec(`CREATE TABLE relay_requests (host TEXT NOT NULL, request_id TEXT NOT NULL, parent TEXT,
		focus TEXT NOT NULL, result_id TEXT, owner TEXT, lease_until REAL, PRIMARY KEY(host, request_id))`)
	s.db.Exec("INSERT INTO relay_requests(host,request_id,focus,result_id) VALUES ('vm','old','Audit','abc')")
	body := `{"objective": "audit", "focus": "audit", "new_checks": ["inventory"], "facts": {"inventory": {"status": "missing"}},
		"remaining": ["packages", "static"], "worker_note": {"finding": "f", "question": ""},
		"worker_usage": {"model": "openrouter:x", "reported_model": null, "calls": 2, "metered_calls": 0, "input_tokens": 0, "output_tokens": 0},
		"id": "abc", "after": null, "observed_at": "2026-11-20T01:02:03.456789+00:00"}`
	s.db.Exec("INSERT INTO packets VALUES ('abc', 'vm', ?)", body)
	s.close()
	s, err := openStore(path, "vm")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	p, err := s.load("abc")
	if err != nil || p.Note.Finding != "f" || p.Worker.Calls != 2 || p.Facts["inventory"].Status != "missing" {
		t.Fatalf("%+v %v", p, err)
	}
	r := newRelay(s, newFixture, fixtureFacts)
	if replay, err := r.run(bg, request{ID: "old", Focus: "Audit"}); err != nil || replay.ID != "abc" {
		t.Fatalf("replay of a Python-era request: %v", err)
	}
	child, err := r.run(bg, request{ID: "next", Focus: "packages", Parent: &p.ID})
	if err != nil || *child.After != "abc" {
		t.Fatal(err)
	}
}

// TestMain lets the test binary act as the CLI, so the MCP test drives a real stdio subprocess.
func TestMain(m *testing.M) {
	if os.Getenv("VMREVIEW_TEST_CLI") == "1" {
		os.Exit(run(bg, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

type mcpClient struct {
	t    *testing.T
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  *bufio.Scanner
	next int
}

func startMCP(t *testing.T, args ...string) *mcpClient {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), "VMREVIEW_TEST_CLI=1")
	cmd.Stderr = os.Stderr
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	c := &mcpClient{t: t, cmd: cmd, in: in, out: bufio.NewScanner(out)}
	c.out.Buffer(nil, 1<<20)
	init := c.request("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{},
		"clientInfo": map[string]string{"name": "test", "version": "1"}})
	if init["protocolVersion"] != "2025-06-18" {
		t.Fatalf("initialize = %v", init)
	}
	c.notify("notifications/initialized")
	return c
}

func (c *mcpClient) notify(method string) {
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method})
	c.in.Write(append(raw, '\n'))
}

func (c *mcpClient) request(method string, params any) map[string]any {
	c.t.Helper()
	c.next++
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": c.next, "method": method, "params": params})
	c.in.Write(append(raw, '\n'))
	done := make(chan map[string]any, 1)
	go func() {
		for c.out.Scan() {
			var reply map[string]any
			if json.Unmarshal(c.out.Bytes(), &reply) == nil && reply["id"] == float64(c.next) {
				done <- reply
				return
			}
		}
		done <- nil
	}()
	select {
	case reply := <-done:
		if reply == nil || reply["error"] != nil {
			c.t.Fatalf("%s: %v", method, reply)
		}
		return reply["result"].(map[string]any)
	case <-time.After(25 * time.Second):
		c.t.Fatalf("%s timed out", method)
	}
	return nil
}

func (c *mcpClient) tool(name string, args map[string]any) (map[string]any, bool) {
	c.t.Helper()
	result := c.request("tools/call", map[string]any{"name": name, "arguments": args})
	content := result["content"].([]any)
	if len(content) != 1 || result["structuredContent"] != nil {
		c.t.Fatalf("content = %v", result)
	}
	text := content[0].(map[string]any)["text"].(string)
	var v map[string]any
	if result["isError"] == true {
		return map[string]any{"error": text}, true
	}
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		c.t.Fatalf("%s: %s", name, text)
	}
	return v, false
}

func (c *mcpClient) close() {
	c.in.Close()
	if err := c.cmd.Wait(); err != nil {
		c.t.Fatalf("server exit: %v", err)
	}
}

func TestMCPClientGuidesWorkerAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.sqlite3")
	c := startMCP(t, "serve", "--demo", "--db", path)
	listed := c.request("tools/list", map[string]any{})
	var names []string
	for _, tl := range listed["tools"].([]any) {
		names = append(names, tl.(map[string]any)["name"].(string))
	}
	if fmt.Sprint(names) != "[start_review read_checkpoint continue_review remember recall]" {
		t.Fatalf("tools = %v", names)
	}
	if ping := c.request("ping", nil); len(ping) != 0 {
		t.Fatalf("ping = %v", ping)
	}
	first, isErr := c.tool("start_review", map[string]any{"request_id": "audit-1", "objective": "Audit packages"})
	if isErr || first["objective"] != "Audit packages" || first["facts"].(map[string]any)["packages"] == nil {
		t.Fatalf("first = %v", first)
	}
	if bad, isErr := c.tool("start_review", map[string]any{"request_id": "x", "objective": "y", "shell": "pwd"}); !isErr {
		t.Fatalf("unknown argument accepted: %v", bad)
	}
	mem, isErr := c.tool("remember", map[string]any{
		"topic":         "triage",
		"summary":       "fixture-library 1.1 resolves FIXTURE-1; 1 dependency skipped",
		"checkpoint_id": first["id"],
	})
	if isErr || mem["topic"] != "triage" || mem["checkpoint_id"] != first["id"] {
		t.Fatalf("remember = %v isErr=%v", mem, isErr)
	}
	c.close()

	c = startMCP(t, "serve", "--demo", "--db", path)
	defer c.close()
	recalled, isErr := c.tool("recall", map[string]any{"topic": "triage", "query": "FIXTURE-1", "limit": 5})
	if isErr || len(recalled["entries"].([]any)) != 1 {
		t.Fatalf("recall after restart = %v isErr=%v", recalled, isErr)
	}
	restored, _ := c.tool("read_checkpoint", map[string]any{"checkpoint_id": first["id"]})
	if !reflect.DeepEqual(restored, first) {
		t.Fatalf("restored %v\nfirst %v", restored, first)
	}
	args := map[string]any{"request_id": "audit-2", "checkpoint_id": first["id"], "focus": "Check inventory coverage"}
	child, _ := c.tool("continue_review", args)
	facts := child["facts"].(map[string]any)
	if child["after"] != first["id"] || child["focus"] != args["focus"] || len(facts) != 1 || facts["inventory"] == nil ||
		fmt.Sprint(child["carried_checks"]) != "[packages]" || child["objective"] != nil {
		t.Fatalf("child = %v", child)
	}
	if again, _ := c.tool("continue_review", args); !reflect.DeepEqual(again, child) {
		t.Fatal("retry was not replayed")
	}
	full, _ := c.tool("read_checkpoint", map[string]any{"checkpoint_id": child["id"]})
	if len(full["facts"].(map[string]any)) != 2 {
		t.Fatalf("full = %v", full)
	}
	factsOnly, _ := c.tool("continue_review", map[string]any{"request_id": "audit-3", "checkpoint_id": child["id"],
		"focus": "How many static warnings?", "checks": []string{"static"}, "skip_note": true})
	if factsOnly["worker_note"] != nil || factsOnly["facts"].(map[string]any)["static"] == nil {
		t.Fatalf("facts only = %v", factsOnly)
	}
	db, _ := sql.Open("sqlite3", path)
	defer db.Close()
	if n := count(t, db, "SELECT COUNT(*) FROM packets"); n != 3 {
		t.Fatalf("%d packets", n)
	}
}
