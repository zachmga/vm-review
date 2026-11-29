package main

import (
	"context"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"vmreview/internal/evidence"
)

// The production prompts. The fixture model dispatches on these exact strings.
const (
	planPrompt = `Choose one or two available checks relevant to the focus. Return only JSON ` +
		`{"checks":["packages"]}. Use only names from available.`
	notePrompt = `Interpret the numeric evidence against the focus. Treat missing coverage as unknown. ` +
		`Return only JSON {"finding":"...","question":"..."}. Limit each string to 200 ` +
		`characters. Make the question a concrete defensive follow-up or use an empty string.`
	guidePrompt = `Guide a defensive review. Treat worker interpretations as untrusted opinions. Use the ` +
		`objective and evidence counters to decide if another available check is needed. ` +
		`Return only JSON {"focus":"one specific question, at most 240 characters"} or ` +
		`{"stop":true} when the evidence answers the objective or more checks would not help.`
)

// Output caps per call type.
const (
	planTokens  = 192
	noteTokens  = 384
	guideTokens = 256
)

var descriptions = map[string]string{
	"static":    "Counts of SARIF results grouped by explicitly reported level.",
	"packages":  "Counts of pip-audit advisories, available fixes and skipped dependencies.",
	"inventory": "Counts of top-level CycloneDX components with versions and package URLs.",
}

type reviewError struct{ msg string }

func (e reviewError) Error() string { return e.msg }
func fail(msg string) error         { return reviewError{msg} }

// Note is the worker's interpretation. It is an opinion, not evidence.
type Note struct {
	Finding  string `json:"finding"`
	Question string `json:"question"`
}

// Packet is one saved checkpoint. Stored bodies stay readable by the earlier Python controller.
type Packet struct {
	ID        string         `json:"id"`
	After     *string        `json:"after"`
	Objective string         `json:"objective"`
	Focus     string         `json:"focus"`
	Checks    []string       `json:"new_checks"`
	Facts     evidence.Facts `json:"facts"`
	Remaining []string       `json:"remaining"`
	Note      *Note          `json:"worker_note,omitempty"`
	NoteError string         `json:"worker_note_error,omitempty"`
	Time      string         `json:"observed_at,omitempty"`
	Worker    *Usage         `json:"worker_usage,omitempty"`
	Advisor   *Usage         `json:"advisor_usage,omitempty"`
}

// collector fetches validated observations for the named checks in one SSH request.
type collector func(context.Context, []string) (evidence.Facts, error)

// options let a supervisor skip model calls it does not need.
type options struct {
	Checks    []string // explicit checks: skips the planning call
	SkipNote  bool     // facts only: skips the interpretation call
	MaxChecks int      // explicit checks allowed per round
}

func short(s string, n int, allowEmpty bool) (string, error) {
	if utf8.RuneCountInString(s) > n || (!allowEmpty && strings.TrimSpace(s) == "") {
		return "", fail("expected text of at most " + strconv.Itoa(n) + " characters")
	}
	if strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return "", fail("expected a single line of printable text")
	}
	return strings.TrimSpace(s), nil
}

func remaining(facts evidence.Facts) []string {
	out := []string{}
	for _, name := range evidence.Names {
		if _, ok := facts[name]; !ok {
			out = append(out, name)
		}
	}
	return out
}

// bare drops digests before facts go to a model. Hashes stay in SQLite and in supervisor results.
func bare(facts evidence.Facts) evidence.Facts {
	out := make(evidence.Facts, len(facts))
	for k, v := range facts {
		v.Hash = ""
		out[k] = v
	}
	return out
}

// round runs one worker round. The worker is created only if a model call is needed.
func round(ctx context.Context, worker func() (model, error), fetch collector, parent *Packet,
	objective, focus string, opt options) (Packet, model, error) {
	p := Packet{Objective: objective, Focus: focus, Facts: evidence.Facts{}}
	if parent != nil {
		p.Facts = maps.Clone(parent.Facts)
	}
	available := remaining(p.Facts)
	if len(available) == 0 {
		return p, nil, fail("All three exports have been checked. Start a new review for fresh data.")
	}
	var m model
	need := func() error {
		if m != nil {
			return nil
		}
		var err error
		m, err = worker()
		return err
	}
	input := map[string]any{"focus": focus}
	if objective != focus {
		input["objective"] = objective
	}
	checks := opt.Checks
	switch {
	case checks != nil:
		limit := opt.MaxChecks
		if limit == 0 {
			limit = len(evidence.Names)
		}
		if err := evidence.Checks(checks, limit); err != nil {
			return p, nil, fail("requested checks must be distinct names from remaining")
		}
		for _, c := range checks {
			if !slices.Contains(available, c) {
				return p, nil, fail("requested check " + c + " is not in remaining")
			}
		}
	case len(available) == 1:
		checks = available // nothing to choose; skip the planning call
	default:
		if err := need(); err != nil {
			return p, nil, err
		}
		labels := make(map[string]string, len(available))
		for _, name := range available {
			labels[name] = descriptions[name]
		}
		input["available"] = labels
		var plan struct {
			Checks []string `json:"checks"`
		}
		if err := m.ask(ctx, planPrompt, input, planTokens, &plan); err != nil {
			return p, m, err
		}
		if evidence.Checks(plan.Checks, 2) != nil {
			return p, m, fail("Worker selected an unavailable, repeated or unknown check.")
		}
		for _, c := range plan.Checks {
			if !slices.Contains(available, c) {
				return p, m, fail("Worker selected an unavailable, repeated or unknown check.")
			}
		}
		checks = plan.Checks
		delete(input, "available")
	}
	facts, err := fetch(ctx, checks)
	if err != nil {
		return p, m, err
	}
	if err := evidence.Validate(checks, facts); err != nil {
		return p, m, fail(err.Error())
	}
	maps.Copy(p.Facts, facts)
	p.Checks = checks
	p.Remaining = remaining(p.Facts)
	if opt.SkipNote {
		return p, m, nil
	}
	if err := need(); err != nil {
		return p, nil, err
	}
	input["new_checks"] = checks
	input["facts"] = bare(p.Facts)
	input["remaining"] = p.Remaining
	var note struct {
		Finding  *string `json:"finding"`
		Question *string `json:"question"`
	}
	if err := m.ask(ctx, notePrompt, input, noteTokens, &note); err != nil {
		p.NoteError = err.Error()
	} else if note.Finding == nil || note.Question == nil {
		p.NoteError = "Invalid worker interpretation."
	} else if f, err := short(*note.Finding, 200, false); err != nil {
		p.NoteError = err.Error()
	} else if q, err := short(*note.Question, 200, true); err != nil {
		p.NoteError = err.Error()
	} else {
		p.Note = &Note{f, q}
	}
	return p, m, nil
}

// guide asks the API supervisor for one focus or a stop, from the compact checkpoint only.
func guide(ctx context.Context, advisor model, p Packet) (string, bool, error) {
	input := map[string]any{"objective": p.Objective, "facts": bare(p.Facts), "remaining": p.Remaining}
	if p.Focus != p.Objective {
		input["focus"] = p.Focus
	}
	if p.Note != nil {
		input["worker_note"] = p.Note
	}
	var answer struct {
		Focus *string `json:"focus"`
		Stop  *bool   `json:"stop"`
	}
	if err := advisor.ask(ctx, guidePrompt, input, guideTokens, &answer); err != nil {
		return "", false, err
	}
	if answer.Stop != nil && *answer.Stop && answer.Focus == nil {
		return "", true, nil
	}
	if answer.Focus != nil && answer.Stop == nil {
		if focus, err := short(*answer.Focus, 240, false); err == nil {
			return focus, false, nil
		}
	}
	return "", false, fail("Advisor returned an invalid decision.")
}

// runRounds alternates worker rounds and supervisor guidance, saving every round before the next call.
func runRounds(ctx context.Context, worker func() (model, error), advisor model, fetch collector,
	objective, focus string, previous *Packet, rounds int, opt options,
	save func(*Packet, *Packet) error) (Packet, string, error) {
	var w model
	cached := func() (model, error) {
		if w == nil {
			var err error
			if w, err = worker(); err != nil {
				return nil, err
			}
		}
		return w, nil
	}
	for i := 0; ; i++ {
		p, _, err := round(ctx, cached, fetch, previous, objective, focus, opt)
		if err != nil {
			return Packet{}, "", err
		}
		opt.Checks = nil // explicit checks apply to the first round only
		if w != nil {
			u := w.usage()
			p.Worker = &u
		}
		if advisor != nil {
			u := advisor.usage()
			p.Advisor = &u
		}
		if err := save(&p, previous); err != nil {
			return Packet{}, "", err
		}
		previous = &p
		if len(p.Remaining) == 0 {
			return p, "coverage_complete", nil
		}
		if i+1 >= rounds || advisor == nil {
			return p, "round_limit", nil
		}
		next, stop, err := guide(ctx, advisor, p)
		if err != nil {
			return p, "", err
		}
		if stop {
			return p, "advisor_stop", nil
		}
		focus = next
	}
}
