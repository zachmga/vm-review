package main

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"vmreview/fixtures"
	"vmreview/internal/evidence"
)

// fixtureModel is the scripted worker and supervisor for the offline demo and tests.
type fixtureModel struct{ calls int }

func (f *fixtureModel) usage() Usage { return Usage{Model: "offline-fixture", Calls: f.calls} }

func (f *fixtureModel) ask(_ context.Context, instructions string, data any, _ int, dst any) error {
	f.calls++
	in, _ := data.(map[string]any)
	var answer any
	switch instructions {
	case guidePrompt:
		answer = map[string]string{"focus": "Check inventory coverage for packages absent from the audit."}
	case planPrompt:
		available, _ := in["available"].(map[string]string)
		for _, c := range []string{"packages", "inventory", "static"} {
			if _, ok := available[c]; ok {
				answer = map[string][]string{"checks": {c}}
				break
			}
		}
	default:
		checks, _ := in["new_checks"].([]string)
		switch {
		case slices.Contains(checks, "static"):
			answer = Note{"The staged SARIF report contains one warning.", ""}
		case slices.Contains(checks, "inventory"):
			answer = Note{"One of two listed components has a recorded version.", "Which component needs inventory metadata?"}
		default:
			answer = Note{"One advisory has a listed fix and one dependency was skipped.",
				"Does the inventory record versions for every component?"}
		}
	}
	raw, _ := json.Marshal(answer)
	return evidence.Strict(raw, dst)
}

func newFixture() (model, error) { return &fixtureModel{}, nil }

func fixtureFacts(_ context.Context, checks []string) (evidence.Facts, error) {
	facts := evidence.Facts{}
	for _, name := range checks {
		raw, err := fixtures.Read(evidence.Files[name])
		if err != nil {
			return nil, err
		}
		facts[name] = evidence.Parse(name, raw)
	}
	return facts, nil
}

func demo(ctx context.Context) (map[string]any, error) {
	s, err := openStore(":memory:", "fixture")
	if err != nil {
		return nil, err
	}
	defer s.close()
	p, reason, err := runRounds(ctx, newFixture, &fixtureModel{}, fixtureFacts,
		"Assess dependency audit coverage.", "Check package advisories.", nil, 2, options{}, s.save)
	if err != nil {
		return nil, err
	}
	return map[string]any{"mode": "offline fixture", "checkpoint": p, "stop_reason": reason}, nil
}

// reporter exposes the provider-reported model ID of the latest reply.
type reporter interface{ reportedModel() string }

func (p *provider) reportedModel() string { return p.stats.Reported }

func isWord(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }

// exactToken matches Python's (?<![\w.+-])TOKEN(?![\w+-]|\.\w): the token is not part of a longer name or version.
func exactToken(text, token string) bool {
	for start := 0; start <= len(text); {
		i := strings.Index(text[start:], token)
		if i < 0 {
			return false
		}
		i += start
		before, _ := utf8.DecodeLastRuneInString(text[:i])
		rest := text[i+len(token):]
		after, size := utf8.DecodeRuneInString(rest)
		okBefore := i == 0 || !(isWord(before) || strings.ContainsRune(".+-", before))
		okAfter := rest == "" || !(isWord(after) || after == '+' || after == '-')
		if okAfter && after == '.' {
			next, _ := utf8.DecodeRuneInString(rest[size:])
			okAfter = len(rest) == size || !isWord(next)
		}
		if okBefore && okAfter {
			return true
		}
		start = i + 1
	}
	return false
}

// checkModel sends up to two real requests with synthetic evidence and verifies the worker's answer.
func checkModel(ctx context.Context, spec string, worker model) (map[string]any, error) {
	started := time.Now()
	objective := "Identify a package with a recorded fix. Include its exact name and fixed version in the finding."
	var identities []string
	reported := func() string {
		if r, ok := worker.(reporter); ok {
			return r.reportedModel()
		}
		return ""
	}
	fetch := func(ctx context.Context, checks []string) (evidence.Facts, error) {
		identities = append(identities, reported())
		return fixtureFacts(ctx, checks)
	}
	p, _, err := round(ctx, func() (model, error) { return worker, nil }, fetch, nil, objective, objective, options{})
	if err != nil {
		return nil, err
	}
	identities = append(identities, reported())
	if p.NoteError != "" {
		return nil, fail("Live interpretation failed: " + p.NoteError)
	}
	pkg, ok := p.Facts["packages"]
	if !ok || pkg.Fixes == nil || len(*pkg.Fixes) == 0 {
		return nil, fail("The live worker did not select the dependency report.")
	}
	example := (*pkg.Fixes)[0]
	for _, f := range [][2]string{{"package", example.Package}, {"fixed_version", example.Version}} {
		if !exactToken(p.Note.Finding, f[1]) {
			return nil, fail("Live interpretation did not include the fixture's exact " + f[0] + ".")
		}
	}
	if spec == openRouterInklingModel {
		// OpenRouter sometimes returns the dated release ID for a model alias.
		_, name, _ := strings.Cut(spec, ":")
		pattern := regexp.MustCompile(`^` + regexp.QuoteMeta(name) + `(?:-\d{8})?$`)
		for _, id := range identities {
			if !pattern.MatchString(id) {
				return nil, fail("The provider did not identify both replies as Inkling 2 Mini.")
			}
		}
	}
	mode := "live provider with synthetic evidence"
	if name, local := strings.CutPrefix(spec, "local:"); local {
		mode = "local inference with synthetic evidence"
		for _, id := range identities {
			if id != name {
				return nil, fail("The local endpoint did not report the requested model alias on both replies.")
			}
		}
	}
	return map[string]any{"mode": mode, "passed": true,
		"provider_reported_models": identities, "elapsed_ms": time.Since(started).Milliseconds(),
		"usage": worker.usage(), "checks": p.Checks, "worker_note": p.Note}, nil
}
