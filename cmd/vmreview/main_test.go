package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vmreview/internal/evidence"
)

var bg = context.Background()

// scripted replays fixed JSON answers and records what it was sent.
type scripted struct {
	replies  []string
	prompts  []string
	inputs   []string
	reported string
}

func (s *scripted) usage() Usage          { return Usage{Model: "scripted", Calls: len(s.prompts)} }
func (s *scripted) reportedModel() string { return s.reported }
func (s *scripted) ask(_ context.Context, prompt string, data any, _ int, dst any) error {
	raw, _ := json.Marshal(data)
	s.prompts = append(s.prompts, prompt)
	s.inputs = append(s.inputs, string(raw))
	if len(s.replies) == 0 {
		return errors.New("no scripted reply")
	}
	reply := s.replies[0]
	s.replies = s.replies[1:]
	return evidence.Strict([]byte(reply), dst)
}

func missing(_ context.Context, checks []string) (evidence.Facts, error) {
	facts := evidence.Facts{}
	for _, c := range checks {
		facts[c] = evidence.Item{Status: "missing"}
	}
	return facts, nil
}

func TestHostValidation(t *testing.T) {
	for _, host := range []string{"-oProxyCommand=x", "host name", "host;cmd", "", strings.Repeat("a", 129)} {
		if validHost(host) == nil {
			t.Errorf("accepted %q", host)
		}
	}
	if validHost("review-vm.lan_1") != nil {
		t.Error("rejected a normal alias")
	}
}

func TestProviderContracts(t *testing.T) {
	for kind, ep := range endpoints {
		t.Run(kind, func(t *testing.T) {
			var got *http.Request
			var body map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r
				json.NewDecoder(r.Body).Decode(&body)
				answer := `{"checks":["static"]}`
				if kind == "anthropic" {
					json.NewEncoder(w).Encode(map[string]any{"model": "m", "content": []map[string]string{{"type": "text", "text": answer}},
						"usage": map[string]int{"input_tokens": 10, "output_tokens": 5}})
				} else {
					json.NewEncoder(w).Encode(map[string]any{"model": "m", "choices": []map[string]any{{"message": map[string]string{"content": answer}}},
						"usage": map[string]int{"prompt_tokens": 10, "completion_tokens": 5}})
				}
			}))
			defer srv.Close()
			endpoints[kind] = endpoint{ep.key, srv.URL}
			defer func() { endpoints[kind] = ep }()
			t.Setenv(ep.key, "fixture-key")
			m, err := live(kind + ":fixture")
			if err != nil {
				t.Fatal(err)
			}
			var plan struct {
				Checks []string `json:"checks"`
			}
			if err := m.ask(bg, "select", map[string]any{"focus": "audit"}, 192, &plan); err != nil {
				t.Fatal(err)
			}
			if plan.Checks[0] != "static" || m.usage().Output != 5 || m.usage().Metered != 1 {
				t.Fatalf("plan %v usage %+v", plan, m.usage())
			}
			cap := "max_tokens"
			if kind == "openai" {
				cap = "max_completion_tokens"
			}
			if body[cap] != float64(192) {
				t.Fatalf("%s = %v", cap, body[cap])
			}
			messages := body["messages"].([]any)
			if kind == "anthropic" {
				if got.Header.Get("x-api-key") != "fixture-key" || got.Header.Get("anthropic-version") != "2023-06-01" || body["system"] != "select" {
					t.Fatal("anthropic headers or system prompt")
				}
			} else if got.Header.Get("Authorization") != "Bearer fixture-key" || messages[0].(map[string]any)["role"] != "system" {
				t.Fatal("bearer header or system message")
			}
		})
	}
}

func TestProviderFailures(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "")
	if _, err := live("openai:fixture"); err == nil {
		t.Fatal("accepted a missing key")
	}
	for _, spec := range []string{"nope:model", "openai:", "openai"} {
		if _, err := live(spec); err == nil {
			t.Errorf("accepted %q", spec)
		}
	}
	t.Setenv("OPENAI_API_KEY", "test")
	ep := endpoints["openai"]
	defer func() { endpoints["openai"] = ep }()
	for name, handler := range map[string]http.HandlerFunc{
		"oversize": func(w http.ResponseWriter, _ *http.Request) { w.Write(bytes.Repeat([]byte("x"), 65537)) },
		"broken":   func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "broken") },
		"empty":    func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{"choices":[]}`) },
		"prose": func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{"choices":[{"message":{"content":"sure!"}}]}`)
		},
		"extra": func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{"choices":[{"message":{"content":"{\"checks\":[],\"shell\":1}"}}]}`)
		},
		"http500": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) },
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://example.invalid/", http.StatusTemporaryRedirect)
		},
	} {
		srv := httptest.NewServer(handler)
		endpoints["openai"] = endpoint{ep.key, srv.URL}
		m, _ := live("openai:fixture")
		var dst struct {
			Checks []string `json:"checks"`
		}
		if err := m.ask(bg, "test", map[string]any{}, 20, &dst); err == nil {
			t.Errorf("%s: accepted", name)
		}
		srv.Close()
	}
}

func TestUnfence(t *testing.T) {
	for in, want := range map[string]string{
		"```json\n{\"a\":1}\n```": `{"a":1}`,
		"```\n{\"a\":1}```":       `{"a":1}`,
		"```{\"a\":1}```":         `{"a":1}`,
		` {"a":1} `:               `{"a":1}`,
	} {
		if got := unfence(in); got != want {
			t.Errorf("unfence(%q) = %q", in, got)
		}
	}
}

func TestLiveCheckVerdict(t *testing.T) {
	name := "thinkingmachines/inkling-2-mini"
	for _, c := range []struct {
		identity, finding string
		passed            bool
	}{
		{name, "Upgrade fixture-library to 1.1.", true},
		{name + "-20261120", "Upgrade fixture-library to 1.1.", true},
		{"", "Upgrade fixture-library to 1.1.", false},
		{"other-model", "Upgrade fixture-library to 1.1.", false},
		{name, "Upgrade fixture-library to 1.10.", false},
		{name, "Upgrade fixture-library-2 to 1.1.", false},
		{name, "Upgrade my.fixture-library to 1.1", false},
		{name, "fixture-library (1.1)", true},
	} {
		w := &scripted{reported: c.identity, replies: []string{`{"checks":["packages"]}`,
			`{"finding":` + quote(c.finding) + `,"question":""}`}}
		_, err := checkModel(bg, openRouterInklingModel, w)
		if (err == nil) != c.passed {
			t.Errorf("%q %q: err=%v", c.identity, c.finding, err)
		}
	}
}

func quote(s string) string { raw, _ := json.Marshal(s); return string(raw) }

func TestTwoRoundDemo(t *testing.T) {
	out, err := demo(bg)
	if err != nil {
		t.Fatal(err)
	}
	p := out["checkpoint"].(Packet)
	if len(p.Facts) != 2 || p.Facts["packages"].Status != "ok" || p.Facts["inventory"].Status != "ok" {
		t.Fatalf("facts = %v", p.Facts)
	}
	if p.Advisor.Calls != 1 || p.Worker.Calls != 4 {
		t.Fatalf("advisor %d worker %d", p.Advisor.Calls, p.Worker.Calls)
	}
	if raw, _ := json.Marshal(p); len(raw) >= 2000 {
		t.Fatalf("checkpoint is %d bytes", len(raw))
	}
}

func once(m model) func() (model, error) { return func() (model, error) { return m, nil } }

func TestInvalidPlanNeverReachesSSH(t *testing.T) {
	for _, answer := range []string{`{"checks":["packages"],"shell":"pwd"}`, `{"checks":["x"]}`,
		`{"checks":["inventory","inventory"]}`, `{"checks":["static","packages","inventory"]}`, `{"checks":[]}`} {
		called := false
		fetch := func(context.Context, []string) (evidence.Facts, error) { called = true; return nil, nil }
		if _, _, err := round(bg, once(&scripted{replies: []string{answer}}), fetch, nil, "audit", "inventory", options{}); err == nil || called {
			t.Errorf("%s: err=%v called=%v", answer, err, called)
		}
	}
}

func TestInvalidNotePreservesEvidence(t *testing.T) {
	for _, note := range []string{`{"invalid":true}`, `{"finding":"x"}`, `{"finding":"","question":""}`,
		`{"finding":"` + strings.Repeat("x", 201) + `","question":""}`, `{"finding":"a\nb","question":""}`} {
		p, _, err := round(bg, once(&scripted{replies: []string{`{"checks":["inventory"]}`, note}}), missing, nil, "audit", "bom", options{})
		if err != nil || p.NoteError == "" || p.Note != nil || p.Facts["inventory"].Status != "missing" {
			t.Errorf("%s: %+v %v", note, p, err)
		}
	}
}

func TestCallSavings(t *testing.T) {
	parent := &Packet{ID: "p", Objective: "audit", Facts: evidence.Facts{
		"packages": {Status: "missing"}, "static": {Status: "missing"}}}
	w := &scripted{replies: []string{`{"finding":"ok","question":""}`}}
	p, _, err := round(bg, once(w), missing, parent, "audit", "inventory?", options{})
	if err != nil || len(w.prompts) != 1 || w.prompts[0] != notePrompt || p.Checks[0] != "inventory" {
		t.Fatalf("one remaining check should skip planning: %v %v", w.prompts, err)
	}
	if strings.Contains(w.inputs[0], "sha256") {
		t.Fatal("digests were sent to the worker")
	}
	w = &scripted{replies: []string{`{"finding":"ok","question":""}`}}
	p, _, err = round(bg, once(w), fixtureFacts, nil, "audit", "audit", options{Checks: []string{"packages", "inventory"}})
	if err != nil || len(w.prompts) != 1 || len(p.Checks) != 2 || strings.Contains(w.inputs[0], `"objective"`) {
		t.Fatalf("explicit checks should skip planning: %v %v %s", w.prompts, err, w.inputs)
	}
	built := false
	p, m, err := round(bg, func() (model, error) { built = true; return nil, errors.New("no key") }, fixtureFacts, nil,
		"audit", "audit", options{Checks: []string{"static"}, SkipNote: true})
	if err != nil || built || m != nil || p.Facts["static"].Metrics["warning"] != 1 {
		t.Fatalf("facts-only round made a model: built=%v err=%v", built, err)
	}
	if _, _, err := round(bg, once(w), missing, parent, "audit", "x", options{Checks: []string{"static"}}); err == nil {
		t.Fatal("accepted an already-checked export")
	}
}

func TestAdvisorCanStopEarly(t *testing.T) {
	s, _ := openStore(":memory:", "vm")
	defer s.close()
	advisor := &scripted{replies: []string{`{"stop":true}`}}
	p, reason, err := runRounds(bg, newFixture, advisor, missing, "audit", "packages", nil, 3, options{}, s.save)
	if err != nil || reason != "advisor_stop" || p.After != nil {
		t.Fatalf("%s %v %+v", reason, err, p)
	}
	for _, bad := range []string{`{"stop":false}`, `{"stop":true,"focus":"x"}`, `{"focus":""}`, `{"next":"x"}`} {
		_, _, err := runRounds(bg, newFixture, &scripted{replies: []string{bad}}, missing, "audit", "packages", nil, 2, options{}, s.save)
		if err == nil {
			t.Errorf("advisor %s accepted", bad)
		}
	}
}

func cli(t *testing.T, args ...string) (int, map[string]any) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(bg, args, strings.NewReader(""), &out, &errOut)
	stream := out.Bytes()
	if code != 0 {
		stream = errOut.Bytes()
	}
	var v map[string]any
	if json.Unmarshal(stream, &v) != nil && code != 2 {
		t.Fatalf("exit %d: not JSON: %s", code, stream)
	}
	return code, v
}

func TestCLIResumeAndFailureRecovery(t *testing.T) {
	var advisorReplies []string
	newWorker = func(spec string) (model, error) {
		if spec == "a:b" {
			return &scripted{replies: advisorReplies}, nil
		}
		return &fixtureModel{}, nil
	}
	newCollector = func(string, string) collector { return missing }
	defer func() { newWorker, newCollector = live, sshCollector }()
	db := filepath.Join(t.TempDir(), "review.db")
	base := []string{"--db", db, "--host", "vm"}
	code, first := cli(t, append([]string{"run", "--objective", "audit"}, base...)...)
	if code != 0 {
		t.Fatalf("run exit %d %v", code, first)
	}
	key := first["checkpoint"].(map[string]any)["id"].(string)
	_, second := cli(t, append([]string{"run", "--after", key, "--focus", "inventory"}, base...)...)
	if second["checkpoint"].(map[string]any)["after"] != key {
		t.Fatalf("second = %v", second)
	}
	code, shown := cli(t, append([]string{"show", key}, base...)...)
	if code != 0 || shown["id"] != key || shown["observed_at"] == nil {
		t.Fatalf("show = %d %v", code, shown)
	}
	if code, _ := cli(t, append(append([]string{"show"}, base...), "--host", "other", key)...); code != 1 {
		t.Fatalf("other host exit %d", code)
	}
	if code, _ := cli(t, "show", "--db", filepath.Join(t.TempDir(), "none.db"), "--host", "vm", key); code != 1 {
		t.Fatal("show created a database")
	}
	advisorReplies = []string{`{"wrong":"decision"}`}
	code, failed := cli(t, append([]string{"run", "--objective", "audit", "--rounds", "2", "--advisor", "a:b"}, base...)...)
	if code != 1 || failed["last_saved_checkpoint"] == nil {
		t.Fatalf("advisor failure = %d %v", code, failed)
	}
	_, saved := cli(t, append([]string{"show", failed["last_saved_checkpoint"].(string)}, base...)...)
	if checks := saved["new_checks"].([]any); len(checks) != 1 || checks[0] != "packages" {
		t.Fatalf("saved = %v", saved)
	}
	_, facts := cli(t, append([]string{"run", "--objective", "skips?", "--checks", "packages,static", "--skip-note"}, base...)...)
	cp := facts["checkpoint"].(map[string]any)
	if cp["worker_usage"] != nil || cp["worker_note"] != nil || len(cp["new_checks"].([]any)) != 2 {
		t.Fatalf("facts-only run = %v", cp)
	}
	for _, bad := range [][]string{
		{"run", "--host", "vm", "--db", db},
		{"run", "--host", "vm", "--db", db, "--objective", "a", "--after", key},
		{"run", "--host", "vm", "--db", db, "--objective", "a", "--rounds", "4"},
		{"run", "--host", "vm", "--db", db, "--objective", "a", "--checks", "x"},
		{"serve"}, {"nope"},
	} {
		if code, _ := cli(t, bad...); code != 2 {
			t.Errorf("%v: exit %d", bad, code)
		}
	}
	if code, _ := cli(t, "run", "--host", "vm", "--db", db, "--objective", "a", "--rounds", "2"); code != 1 {
		t.Error("multiple rounds without an advisor")
	}
}

func TestLocalProviderContractAndValidation(t *testing.T) {
	for _, bad := range []string{
		"",
		"http://localhost:8080/v1/chat/completions",
		"http://example.com/v1/chat/completions",
		"http://192.0.2.10:8080/v1/chat/completions",
		"https://127.0.0.1:8080/v1/chat/completions",
		"http://127.0.0.1:8080/v1/responses",
		"http://127.0.0.1:8080/v1/chat/completions?foo=1",
		"http://127.0.0.1:8080/v1/chat/completions#frag",
		"http://user@127.0.0.1:8080/v1/chat/completions",
		"http://[::1%25lo]:8080/v1/chat/completions",
	} {
		t.Setenv("VMREVIEW_LOCAL_URL", bad)
		if _, err := live("local:inkling-2-mini"); err == nil {
			t.Errorf("accepted invalid VMREVIEW_LOCAL_URL %q", bad)
		}
	}
	t.Setenv("VMREVIEW_LOCAL_URL", "http://[::1]:8080/v1/chat/completions")
	if _, err := live("local:inkling-2-mini"); err != nil {
		t.Fatalf("rejected IPv6 loopback: %v", err)
	}

	var got *http.Request
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		json.NewDecoder(r.Body).Decode(&body)
		json.NewEncoder(w).Encode(map[string]any{
			"model":   "inkling-2-mini",
			"choices": []map[string]any{{"message": map[string]string{"content": `{"checks":["packages"]}`}}},
			"usage":   map[string]int{"prompt_tokens": 12, "completion_tokens": 4},
		})
	}))
	defer srv.Close()

	// Local inference must not require or transmit hosted provider API keys.
	t.Setenv("OPENROUTER_API_KEY", "secret-should-not-be-sent")
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("VMREVIEW_LOCAL_URL", srv.URL+"/v1/chat/completions")
	m, err := live("local:inkling-2-mini")
	if err != nil {
		t.Fatal(err)
	}
	var plan struct {
		Checks []string `json:"checks"`
	}
	if err := m.ask(bg, planPrompt, map[string]any{"focus": "audit"}, 192, &plan); err != nil {
		t.Fatal(err)
	}
	if got.URL.Path != "/v1/chat/completions" || got.Header.Get("Authorization") != "" || got.Header.Get("x-api-key") != "" {
		t.Fatalf("unexpected local request path=%q auth=%q x-api-key=%q", got.URL.Path, got.Header.Get("Authorization"), got.Header.Get("x-api-key"))
	}
	rf, _ := body["response_format"].(map[string]any)
	if rf["type"] != "json_object" || body["max_tokens"] != float64(192) || body["model"] != "inkling-2-mini" {
		t.Fatalf("local body = %v", body)
	}
	if m.usage().Reported != "inkling-2-mini" || m.usage().Metered != 1 || m.usage().Input != 12 {
		t.Fatalf("local usage = %+v", m.usage())
	}

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }))
	defer errSrv.Close()
	t.Setenv("VMREVIEW_LOCAL_URL", errSrv.URL+"/v1/chat/completions")
	m, _ = live("local:inkling-2-mini")
	if err := m.ask(bg, planPrompt, map[string]any{}, 192, &plan); err == nil || !strings.Contains(err.Error(), "local inference") {
		t.Fatalf("local 500 err = %v", err)
	}
}

func TestLocalVsPaidProviderDistinction(t *testing.T) {
	localHits, paidHits := 0, 0
	localModel := "inkling-2-mini"
	reply := func(w http.ResponseWriter, modelID string, call int) {
		content := `{"checks":["packages"]}`
		if call%2 == 0 {
			content = `{"finding":"Upgrade fixture-library to 1.1.","question":""}`
		}
		json.NewEncoder(w).Encode(map[string]any{
			"model":   modelID,
			"choices": []map[string]any{{"message": map[string]string{"content": content}}},
			"usage":   map[string]int{"prompt_tokens": 20, "completion_tokens": 10},
		})
	}
	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("local server received Authorization header")
		}
		localHits++
		reply(w, localModel, localHits)
	}))
	defer localSrv.Close()

	paidSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer paid-key" {
			t.Errorf("paid server missing Bearer auth: %q", r.Header.Get("Authorization"))
		}
		paidHits++
		reply(w, "thinkingmachines/inkling-2-mini", paidHits)
	}))
	defer paidSrv.Close()

	orig := endpoints["openrouter"]
	endpoints["openrouter"] = endpoint{orig.key, paidSrv.URL}
	defer func() { endpoints["openrouter"] = orig }()

	// 1. Default check-model (local:inkling-2-mini) succeeds without OPENROUTER_API_KEY and never contacts the paid provider.
	t.Setenv("VMREVIEW_LOCAL_URL", localSrv.URL+"/v1/chat/completions")
	t.Setenv("OPENROUTER_API_KEY", "")
	code, localOut := cli(t, "check-model")
	if code != 0 || localHits != 2 || paidHits != 0 {
		t.Fatalf("local check-model: code=%d localHits=%d paidHits=%d out=%v", code, localHits, paidHits, localOut)
	}
	if localOut["mode"] != "local inference with synthetic evidence" || localOut["passed"] != true {
		t.Fatalf("local check-model output = %v", localOut)
	}

	// 2. Local check-model rejects a server reporting a different model ID than the requested alias.
	localModel = "thinkingmachines/inkling-2-mini"
	if code, _ := cli(t, "check-model", "--worker", "local:inkling-2-mini"); code != 1 {
		t.Fatalf("local check-model accepted mismatched alias: exit %d", code)
	}
	localModel = "inkling-2-mini"

	// 3. Explicit paid check-model fails when OPENROUTER_API_KEY is unset, even if VMREVIEW_LOCAL_URL is set.
	prevLocal := localHits
	if code, _ := cli(t, "check-model", "--worker", openRouterInklingModel); code != 1 || localHits != prevLocal || paidHits != 0 {
		t.Fatalf("paid check-model without key: code=%d localHits=%d->%d paidHits=%d", code, prevLocal, localHits, paidHits)
	}

	// 4. Explicit paid check-model with OPENROUTER_API_KEY hits only the paid endpoint, never the local endpoint.
	t.Setenv("OPENROUTER_API_KEY", "paid-key")
	code, paidOut := cli(t, "check-model", "--worker", openRouterInklingModel)
	if code != 0 || paidHits != 2 || localHits != prevLocal {
		t.Fatalf("paid check-model: code=%d paidHits=%d localHits=%d->%d out=%v", code, paidHits, prevLocal, localHits, paidOut)
	}
	if paidOut["mode"] != "live provider with synthetic evidence" || paidOut["passed"] != true {
		t.Fatalf("paid check-model output = %v", paidOut)
	}
}

func TestFixturesCLIScope(t *testing.T) {
	newWorker = func(string) (model, error) { return &fixtureModel{}, nil }
	defer func() { newWorker = live }()

	db := filepath.Join(t.TempDir(), "fixtures.sqlite3")
	code, out := cli(t, "run", "--fixtures", "--db", db, "--objective", "Which dependency findings have fixes?")
	if code != 0 || out["evidence_source"] != "synthetic fixtures" {
		t.Fatalf("run --fixtures: code=%d out=%v", code, out)
	}
	cp := out["checkpoint"].(map[string]any)
	id := cp["id"].(string)
	if cp["facts"].(map[string]any)["packages"].(map[string]any)["status"] != "ok" {
		t.Fatalf("fixture packages fact = %v", cp["facts"])
	}
	if code, shown := cli(t, "show", "--fixtures", "--db", db, id); code != 0 || shown["id"] != id {
		t.Fatalf("show --fixtures: code=%d out=%v", code, shown)
	}
	if code, _ := cli(t, "show", "--host", "review-vm", "--db", db, id); code != 1 {
		t.Fatalf("host scope read fixture checkpoint: code=%d", code)
	}
	for _, bad := range [][]string{
		{"run", "--fixtures", "--host", "review-vm", "--objective", "audit"},
		{"run", "--fixtures", "--ssh-config", "ssh.conf", "--objective", "audit"},
		{"show", "--fixtures", "--host", "review-vm", id},
	} {
		if code, _ := cli(t, bad...); code != 2 {
			t.Errorf("%v: exit %d, want 2", bad, code)
		}
	}
}

func TestScrubbedEnv(t *testing.T) {
	for _, ep := range endpoints {
		t.Setenv(ep.key, "secret-value")
	}
	t.Setenv("VMREVIEW_KEEP_TEST", "present")
	kept := false
	for _, kv := range scrubbedEnv() {
		name, _, _ := strings.Cut(kv, "=")
		for _, ep := range endpoints {
			if strings.EqualFold(name, ep.key) {
				t.Errorf("scrubbedEnv retained %s", name)
			}
		}
		if kv == "VMREVIEW_KEEP_TEST=present" {
			kept = true
		}
	}
	if !kept {
		t.Error("scrubbedEnv dropped non-secret variable")
	}
}

func TestMemoryHarnessAndSFTExport(t *testing.T) {
	newWorker = func(string) (model, error) { return &fixtureModel{}, nil }
	defer func() { newWorker = live }()

	dir := t.TempDir()
	db := filepath.Join(dir, "memory.sqlite3")
	code, runOut := cli(t, "run", "--fixtures", "--db", db, "--objective", "Identify fixable packages")
	if code != 0 {
		t.Fatalf("run --fixtures failed: %d %v", code, runOut)
	}
	cpID := runOut["checkpoint"].(map[string]any)["id"].(string)

	// Store and recall memory grounded to the checkpoint.
	code, putOut := cli(t, "memory", "put", "--fixtures", "--db", db,
		"--topic", "packages", "--summary", "Upgrade fixture-library to 1.1; audit skipped dep", "--checkpoint", cpID)
	if code != 0 || putOut["topic"] != "packages" || putOut["checkpoint_id"] != cpID {
		t.Fatalf("memory put: %d %v", code, putOut)
	}
	// Reject memory referencing a missing checkpoint.
	if code, _ := cli(t, "memory", "put", "--fixtures", "--db", db, "--topic", "packages", "--summary", "bad", "--checkpoint", "missing"); code != 1 {
		t.Fatalf("memory put accepted missing checkpoint: %d", code)
	}
	code, listOut := cli(t, "memory", "list", "--fixtures", "--db", db, "--topic", "packages", "--query", "fixture-library")
	if code != 0 || len(listOut["entries"].([]any)) != 1 {
		t.Fatalf("memory list: %d %v", code, listOut)
	}
	// Host isolation: another host sees 0 entries.
	code, otherOut := cli(t, "memory", "list", "--host", "other-vm", "--db", db)
	if code != 0 || len(otherOut["entries"].([]any)) != 0 {
		t.Fatalf("host isolation failed: %d %v", code, otherOut)
	}

	// Custom cyber JSONL input merged with SQLite checkpoints + fixture seeds, deduplicated.
	customIn := filepath.Join(dir, "custom.jsonl")
	sampleLine := `{"conversations":[{"role":"system","content":"sys"},{"role":"user","content":"check macOS launchd persistence"},{"role":"assistant","content":"{\"finding\":\"Review LaunchDaemons\",\"question\":\"\"}"}]}`
	os.WriteFile(customIn, []byte(sampleLine+"\n"+sampleLine+"\n"), 0o600)

	sftOut := filepath.Join(dir, "train.jsonl")
	code, expOut := cli(t, "export-sft", "--fixtures", "--db", db, "--seed-fixtures", "--in", customIn, "--out", sftOut)
	if code != 0 || expOut["written"].(float64) < 8 {
		t.Fatalf("export-sft: %d %v", code, expOut)
	}
	raw, err := os.ReadFile(sftOut)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != int(expOut["written"].(float64)) {
		t.Fatalf("line count %d != written %v", len(lines), expOut["written"])
	}
	if strings.Contains(string(raw), "sha256") {
		t.Fatal("exported SFT leaked sha256 digests")
	}

	// Malformed JSONL is rejected cleanly.
	badIn := filepath.Join(dir, "bad.jsonl")
	os.WriteFile(badIn, []byte(`{"conversations":[{"role":"hacker","content":"x"}]}`+"\n"), 0o600)
	if code, _ := cli(t, "export-sft", "--in", badIn, "--out", filepath.Join(dir, "bad-out.jsonl")); code != 1 {
		t.Fatalf("export-sft accepted invalid role: %d", code)
	}
}

func TestScanAndFuzzCLI(t *testing.T) {
	dir := t.TempDir()
	srcDir := filepath.Join(dir, "repo")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(srcDir, "bug.c"), []byte("void f(char *p) { gets(p); }\n"), 0o644)
	os.WriteFile(filepath.Join(srcDir, "tls.go"), []byte("package p\nvar x = InsecureSkipVerify: true\n"), 0o644)

	sarifPath := filepath.Join(dir, "out", "static.sarif")
	code, out := cli(t, "scan", "--dir", srcDir, "--sarif", sarifPath)
	if code != 0 || out["total_findings"].(float64) < 2 || out["sarif_out"] != sarifPath {
		t.Fatalf("scan --sarif: code=%d out=%v", code, out)
	}
	raw, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	item := evidence.Parse("static", raw)
	if err := evidence.Validate([]string{"static"}, evidence.Facts{"static": item}); err != nil {
		t.Fatalf("scan SARIF failed evidence.Validate: %v", err)
	}
	if item.Metrics["error"] < 2 {
		t.Fatalf("expected >= 2 SARIF errors, got %v", item.Metrics)
	}

	// Reject bad fuzz flags cleanly with exit 2.
	for _, bad := range [][]string{
		{"fuzz", "--fuzztime", "nope"},
		{"fuzz", "--fuzztime", "10m"},
		{"fuzz", "--target", "NotAFuzz"},
		{"fuzz", "--pkg", "./...;rm"},
	} {
		if code, _ := cli(t, bad...); code != 2 {
			t.Errorf("%v: exit %d, want 2", bad, code)
		}
	}

	// Verify fuzzReport.sarif() produces valid SARIF 2.1.0.
	fr := fuzzReport{
		Dir:      ".",
		FuzzTime: "2s",
		Failed:   1,
		Results:  []fuzzResult{{Package: "example/pkg", Target: "FuzzDemo", Status: "fail", ElapsedMS: 50}},
	}
	fuzzSarif, err := fr.sarif()
	if err != nil {
		t.Fatal(err)
	}
	fItem := evidence.Parse("static", fuzzSarif)
	if err := evidence.Validate([]string{"static"}, evidence.Facts{"static": fItem}); err != nil || fItem.Metrics["error"] != 1 {
		t.Fatalf("fuzz SARIF invalid: %+v %v", fItem, err)
	}
}

func TestColabNotebookContract(t *testing.T) {
	type notebook struct {
		NBFormat int `json:"nbformat"`
		Cells    []struct {
			Type   string   `json:"cell_type"`
			Source []string `json:"source"`
		} `json:"cells"`
	}
	load := func(name string) notebook {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("..", "..", "notebooks", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		var nb notebook
		if err := json.Unmarshal(raw, &nb); err != nil {
			t.Fatalf("invalid JSON in %s: %v", name, err)
		}
		if nb.NBFormat != 4 || len(nb.Cells) == 0 {
			t.Fatalf("%s: unexpected nbformat=%d cells=%d", name, nb.NBFormat, len(nb.Cells))
		}
		return nb
	}

	// 1. Inference workbook: pure %%bash cells (zero Python), G4 models, optimization skill, Pi harness, memory DB, supervisor.
	inf := load("colab-inference.ipynb")
	var infCode strings.Builder
	infCells := 0
	for i, c := range inf.Cells {
		if c.Type != "code" {
			continue
		}
		infCells++
		src := strings.Join(c.Source, "")
		if !strings.HasPrefix(src, "%%bash\n") {
			t.Errorf("colab-inference.ipynb cell %d does not use %%%%bash", i)
		}
		if strings.Contains(src, "pip install") || strings.Contains(src, "python ") || strings.Contains(src, "python3 ") {
			t.Errorf("colab-inference.ipynb cell %d invokes Python or pip", i)
		}
		infCode.WriteString(src)
		infCode.WriteByte('\n')
	}
	if infCells < 6 {
		t.Fatalf("colab-inference.ipynb: expected >= 6 code cells, got %d", infCells)
	}
	for _, want := range []string{
		"llama-server",
		"ggml-org/gpt-oss-120b-GGUF",
		"ggml-org/Inkling-2-Mini-GGUF",
		"sybil-solutions/inference-optimisation-skill",
		"--flash-attn on",
		"VMREVIEW_LOCAL_URL",
		"check-model --worker",
		"memory put",
		"memory list",
		"@earendil-works/pi-coding-agent",
		"ADVISOR_SPEC",
		"unset OPENROUTER_API_KEY",
	} {
		if !strings.Contains(infCode.String(), want) {
			t.Errorf("colab-inference.ipynb missing %q", want)
		}
	}

	// 2. Training workbook: Go dataset prep + uv install + minimal single Python Unsloth QLoRA cell + GGUF LoRA eval.
	tr := load("colab-train-inkling.ipynb")
	var trCode strings.Builder
	pyCells := 0
	for _, c := range tr.Cells {
		if c.Type != "code" {
			continue
		}
		src := strings.Join(c.Source, "")
		if !strings.HasPrefix(src, "%%bash\n") {
			pyCells++
			if strings.Contains(src, "device_map") {
				t.Error("colab-train-inkling.ipynb sets manual device_map (violates Unsloth Inkling OOM rule)")
			}
		}
		trCode.WriteString(src)
		trCode.WriteByte('\n')
	}
	if pyCells != 1 {
		t.Fatalf("colab-train-inkling.ipynb: expected exactly 1 Python GPU training cell, got %d", pyCells)
	}
	for _, want := range []string{
		"export-sft",
		"uv pip install",
		"unsloth/Inkling-2-Mini",
		"load_in_4bit=True",
		"resume_from_checkpoint",
		"gcloud storage",
		"convert_lora_to_gguf.py",
		"--lora",
		"check-model --worker local:inkling-2-mini",
	} {
		if !strings.Contains(trCode.String(), want) {
			t.Errorf("colab-train-inkling.ipynb missing %q", want)
		}
	}
}
