package main

// A minimal MCP server over stdio: newline-delimited JSON-RPC 2.0 with the tools capability only.
// Implementing the handful of methods directly keeps the binary free of the SDK's dependency tree.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"sync"

	"vmreview/internal/evidence"
)

var protocolVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

const maxMessage = 1 << 20

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcReply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func schemaOf(required []string, props map[string]any) map[string]any {
	return map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}
}

var (
	requestIDSchema = map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{1,64}$",
		"description": "Caller-chosen ID. Reuse it with the same arguments to retry."}
	checkpointSchema = map[string]any{"type": "string", "description": "Checkpoint ID from an earlier result."}
	checksSchema     = map[string]any{"type": "array", "maxItems": 3, "uniqueItems": true,
		"items":       map[string]any{"enum": []string{"inventory", "packages", "static"}},
		"description": "Optional. Collect these remaining checks in one SSH request and skip the worker's selection call."}
	skipNoteSchema = map[string]any{"type": "boolean",
		"description": "Optional. Return measured facts only, with no worker interpretation call."}
)

var tools = []tool{
	{"start_review", "Run one bounded worker round on the VM's staged reports. Reuse request_id when retrying.",
		schemaOf([]string{"request_id", "objective"}, map[string]any{
			"request_id": requestIDSchema, "checks": checksSchema, "skip_note": skipNoteSchema,
			"objective": map[string]any{"type": "string", "maxLength": 240, "description": "Defensive question for this review."},
		})},
	{"read_checkpoint", "Read a committed checkpoint with all cumulative evidence. Makes no model or SSH call.",
		schemaOf([]string{"checkpoint_id"}, map[string]any{"checkpoint_id": checkpointSchema})},
	{"continue_review", "Run one follow-up round from a checkpoint against its remaining reports. " +
		"Returns only newly observed facts; read_checkpoint has the cumulative set. Reuse request_id when retrying.",
		schemaOf([]string{"request_id", "checkpoint_id", "focus"}, map[string]any{
			"request_id": requestIDSchema, "checkpoint_id": checkpointSchema, "checks": checksSchema,
			"skip_note": skipNoteSchema,
			"focus":     map[string]any{"type": "string", "maxLength": 240, "description": "One follow-up question."},
		})},
	{"remember", "Store a bounded defensive memory note in SQLite for long-context continuity across rounds or restarts. Makes no model or SSH call.",
		schemaOf([]string{"topic", "summary"}, map[string]any{
			"topic":         map[string]any{"type": "string", "maxLength": 64, "description": "Short topic key (e.g. triage, sbom, macos-persistence)."},
			"summary":       map[string]any{"type": "string", "maxLength": 400, "description": "Compact defensive finding or decision to carry forward."},
			"checkpoint_id": checkpointSchema,
		})},
	{"recall", "Recall recent bounded memory notes from SQLite for this host. Makes no model or SSH call.",
		schemaOf([]string{}, map[string]any{
			"topic": map[string]any{"type": "string", "maxLength": 64, "description": "Optional exact topic filter."},
			"query": map[string]any{"type": "string", "maxLength": 120, "description": "Optional case-insensitive substring filter."},
			"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 50, "description": "Optional max entries to return (default 10)."},
		})},
}

// view is what a supervisor receives: no timestamps or usage bookkeeping.
type view struct {
	ID        string         `json:"id"`
	After     *string        `json:"after,omitempty"`
	Objective string         `json:"objective,omitempty"`
	Focus     string         `json:"focus,omitempty"`
	Checks    []string       `json:"new_checks"`
	Facts     evidence.Facts `json:"facts"`
	Carried   []string       `json:"carried_checks,omitempty"`
	Remaining []string       `json:"remaining"`
	Note      *Note          `json:"worker_note,omitempty"`
	NoteError string         `json:"worker_note_error,omitempty"`
}

// fullView carries every cumulative fact. deltaView carries only this round's facts and names the rest.
func fullView(p Packet) view {
	v := view{ID: p.ID, After: p.After, Objective: p.Objective, Focus: p.Focus, Checks: p.Checks,
		Facts: p.Facts, Remaining: p.Remaining, Note: p.Note, NoteError: p.NoteError}
	if v.Focus == v.Objective {
		v.Focus = ""
	}
	return v
}

func deltaView(p Packet) view {
	v := fullView(p)
	v.Objective = ""
	v.Focus = p.Focus
	v.Facts = evidence.Facts{}
	for name, item := range p.Facts {
		if slices.Contains(p.Checks, name) {
			v.Facts[name] = item
		} else {
			v.Carried = append(v.Carried, name)
		}
	}
	slices.Sort(v.Carried)
	return v
}

type server struct {
	relay *relay
	out   io.Writer
	mu    sync.Mutex
	calls sync.WaitGroup
	live  map[string]context.CancelFunc
}

func (s *server) send(reply rpcReply) {
	reply.JSONRPC = "2.0"
	raw, err := json.Marshal(reply)
	if err != nil {
		raw, _ = json.Marshal(rpcReply{JSONRPC: "2.0", ID: reply.ID, Error: &rpcError{-32603, "internal error"}})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.out.Write(append(raw, '\n'))
}

// serveMCP reads requests until EOF. Tool calls run concurrently so ping and cancellation stay responsive.
func serveMCP(ctx context.Context, r *relay, in io.Reader, out io.Writer) error {
	ctx, cancelAll := context.WithCancel(ctx)
	s := &server{relay: r, out: out, live: map[string]context.CancelFunc{}}
	defer func() { cancelAll(); s.calls.Wait() }()
	reader := bufio.NewReaderSize(in, 64<<10)
	for {
		line, err := readLine(reader)
		if len(bytes.TrimSpace(line)) > 0 {
			s.handle(ctx, line)
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func readLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(line)+len(chunk) > maxMessage {
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = r.ReadSlice('\n')
			}
			return []byte("oversize"), err
		}
		line = append(line, chunk...)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return line, err
		}
	}
}

func (s *server) handle(ctx context.Context, line []byte) {
	var msg rpcMessage
	if json.Unmarshal(line, &msg) != nil || msg.JSONRPC != "2.0" {
		s.send(rpcReply{ID: json.RawMessage("null"), Error: &rpcError{-32700, "parse error"}})
		return
	}
	if msg.ID == nil || string(msg.ID) == "null" { // notification
		if msg.Method == "notifications/cancelled" {
			var p struct {
				RequestID json.RawMessage `json:"requestId"`
			}
			if json.Unmarshal(msg.Params, &p) == nil {
				s.mu.Lock()
				if cancel := s.live[string(p.RequestID)]; cancel != nil {
					cancel()
				}
				s.mu.Unlock()
			}
		}
		return
	}
	if msg.Method == "" { // a response to a request we never send
		return
	}
	switch msg.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		json.Unmarshal(msg.Params, &p)
		version := protocolVersions[0]
		if slices.Contains(protocolVersions, p.ProtocolVersion) {
			version = p.ProtocolVersion
		}
		s.send(rpcReply{ID: msg.ID, Result: map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]string{"name": "vm-review", "version": serverVersion},
		}})
	case "ping":
		s.send(rpcReply{ID: msg.ID, Result: struct{}{}})
	case "tools/list":
		s.send(rpcReply{ID: msg.ID, Result: map[string]any{"tools": tools}})
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if json.Unmarshal(msg.Params, &p) != nil || !slices.ContainsFunc(tools, func(t tool) bool { return t.Name == p.Name }) {
			s.send(rpcReply{ID: msg.ID, Error: &rpcError{-32602, "unknown tool"}})
			return
		}
		callCtx, cancel := context.WithCancel(ctx)
		key := string(msg.ID)
		s.mu.Lock()
		s.live[key] = cancel
		s.mu.Unlock()
		s.calls.Add(1)
		go func() {
			defer s.calls.Done()
			text, err := s.call(callCtx, p.Name, p.Arguments)
			cancelled := callCtx.Err() != nil && ctx.Err() == nil
			s.mu.Lock()
			delete(s.live, key)
			s.mu.Unlock()
			cancel()
			if cancelled && err != nil {
				return // cancelled by the client: no response is expected
			}
			if err != nil {
				text = err.Error()
			}
			s.send(rpcReply{ID: msg.ID, Result: map[string]any{
				"content": []map[string]string{{"type": "text", "text": text}},
				"isError": err != nil,
			}})
		}()
	default:
		s.send(rpcReply{ID: msg.ID, Error: &rpcError{-32601, "method not found"}})
	}
}

func (s *server) call(ctx context.Context, name string, args json.RawMessage) (string, error) {
	if len(args) == 0 || string(args) == "null" {
		args = []byte("{}")
	}
	var in struct {
		RequestID  *string  `json:"request_id"`
		Objective  *string  `json:"objective"`
		Checkpoint *string  `json:"checkpoint_id"`
		Focus      *string  `json:"focus"`
		Checks     []string `json:"checks"`
		SkipNote   bool     `json:"skip_note"`
		Topic      *string  `json:"topic"`
		Summary    *string  `json:"summary"`
		Query      *string  `json:"query"`
		Limit      *int     `json:"limit"`
	}
	if evidence.Strict(args, &in) != nil {
		return "", fail("Arguments do not match the tool schema.")
	}
	str := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	hasMemArgs := in.Topic != nil || in.Summary != nil || in.Query != nil || in.Limit != nil
	var v view
	switch name {
	case "read_checkpoint":
		if in.Checkpoint == nil || in.RequestID != nil || in.Objective != nil || in.Focus != nil || in.Checks != nil || in.SkipNote || hasMemArgs {
			return "", fail("read_checkpoint takes only checkpoint_id.")
		}
		p, err := s.relay.s.load(*in.Checkpoint)
		if err != nil {
			return "", err
		}
		v = fullView(p)
	case "start_review":
		if in.Checkpoint != nil || in.Focus != nil || in.Objective == nil || hasMemArgs {
			return "", fail("start_review takes request_id and objective.")
		}
		p, err := s.relay.run(ctx, request{ID: str(in.RequestID), Focus: *in.Objective, Checks: in.Checks, SkipNote: in.SkipNote})
		if err != nil {
			return "", err
		}
		v = fullView(p)
	case "continue_review":
		if in.Objective != nil || in.Checkpoint == nil || in.Focus == nil || hasMemArgs {
			return "", fail("continue_review takes request_id, checkpoint_id and focus.")
		}
		p, err := s.relay.run(ctx, request{ID: str(in.RequestID), Parent: in.Checkpoint, Focus: *in.Focus,
			Checks: in.Checks, SkipNote: in.SkipNote})
		if err != nil {
			return "", err
		}
		v = deltaView(p)
	case "remember":
		if in.Topic == nil || in.Summary == nil || in.RequestID != nil || in.Objective != nil || in.Focus != nil || in.Checks != nil || in.SkipNote || in.Query != nil || in.Limit != nil {
			return "", fail("remember takes topic, summary, and optional checkpoint_id.")
		}
		entry, err := s.relay.s.putMemory(*in.Topic, *in.Summary, str(in.Checkpoint))
		if err != nil {
			return "", err
		}
		raw, err := json.Marshal(entry)
		return string(raw), err
	case "recall":
		if in.RequestID != nil || in.Objective != nil || in.Checkpoint != nil || in.Focus != nil || in.Checks != nil || in.SkipNote || in.Summary != nil {
			return "", fail("recall takes optional topic, query, and limit.")
		}
		limit := 10
		if in.Limit != nil {
			limit = *in.Limit
		}
		entries, err := s.relay.s.listMemory(str(in.Topic), str(in.Query), limit)
		if err != nil {
			return "", err
		}
		raw, err := json.Marshal(map[string]any{"entries": entries})
		return string(raw), err
	}
	raw, err := json.Marshal(v)
	return string(raw), err
}
