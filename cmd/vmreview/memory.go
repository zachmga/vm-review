package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"vmreview/internal/evidence"
)

// MemoryEntry is a bounded defensive note persisted in SQLite so smaller models can work across
// long-context tasks without keeping raw reports or full transcripts in context.
type MemoryEntry struct {
	ID           int64  `json:"id"`
	Topic        string `json:"topic"`
	Summary      string `json:"summary"`
	CheckpointID string `json:"checkpoint_id,omitempty"`
	CreatedAt    string `json:"created_at"`
}

func (s *store) putMemory(topic, summary, checkpointID string) (MemoryEntry, error) {
	t, err := short(topic, 64, false)
	if err != nil {
		return MemoryEntry{}, fail("topic: " + err.Error())
	}
	sum, err := short(summary, 400, false)
	if err != nil {
		return MemoryEntry{}, fail("summary: " + err.Error())
	}
	cpID := strings.TrimSpace(checkpointID)
	if cpID != "" {
		if _, err := s.load(cpID); err != nil {
			return MemoryEntry{}, err
		}
	}
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000+00:00")
	res, err := s.db.Exec(
		`INSERT INTO memory_entries(host, topic, summary, checkpoint_id, created_at) VALUES (?, ?, ?, ?, ?)`,
		s.host, t, sum, cpID, now,
	)
	if err != nil {
		return MemoryEntry{}, err
	}
	id, _ := res.LastInsertId()
	return MemoryEntry{ID: id, Topic: t, Summary: sum, CheckpointID: cpID, CreatedAt: now}, nil
}

func (s *store) listMemory(topic, query string, limit int) ([]MemoryEntry, error) {
	if limit <= 0 {
		limit = 10
	}
	if limit > 50 {
		limit = 50
	}
	topic = strings.TrimSpace(topic)
	query = strings.TrimSpace(query)
	sqlText := `SELECT id, topic, summary, checkpoint_id, created_at FROM memory_entries WHERE host=?`
	args := []any{s.host}
	if topic != "" {
		sqlText += ` AND topic=?`
		args = append(args, topic)
	}
	if query != "" {
		sqlText += ` AND (LOWER(topic) LIKE ? OR LOWER(summary) LIKE ?)`
		pat := "%" + strings.ToLower(query) + "%"
		args = append(args, pat, pat)
	}
	sqlText += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(sqlText, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MemoryEntry{}
	for rows.Next() {
		var e MemoryEntry
		if err := rows.Scan(&e.ID, &e.Topic, &e.Summary, &e.CheckpointID, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *store) listPackets(allHosts bool) ([]Packet, error) {
	query := `SELECT body FROM packets WHERE host=? ORDER BY rowid ASC`
	var args []any
	if allHosts {
		query = `SELECT body FROM packets ORDER BY rowid ASC`
	} else {
		args = append(args, s.host)
	}
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Packet
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, err
		}
		var p Packet
		if json.Unmarshal([]byte(body), &p) == nil {
			out = append(out, p)
		}
	}
	return out, rows.Err()
}

type chatTurn struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type sftSample struct {
	Conversations []chatTurn `json:"conversations"`
}

func makeSample(system string, userPayload any, assistantPayload any) (sftSample, error) {
	userRaw, err := json.Marshal(userPayload)
	if err != nil {
		return sftSample{}, err
	}
	asstRaw, err := json.Marshal(assistantPayload)
	if err != nil {
		return sftSample{}, err
	}
	return sftSample{Conversations: []chatTurn{
		{Role: "system", Content: system},
		{Role: "user", Content: string(userRaw)},
		{Role: "assistant", Content: string(asstRaw)},
	}}, nil
}

// packetSamples derives strict plan + interpretation SFT examples from one committed checkpoint.
func packetSamples(p Packet) []sftSample {
	var samples []sftSample
	if len(p.Checks) >= 1 && len(p.Checks) <= 2 {
		avail := map[string]string{}
		for _, c := range p.Checks {
			if d, ok := descriptions[c]; ok {
				avail[c] = d
			}
		}
		for _, c := range p.Remaining {
			if d, ok := descriptions[c]; ok {
				avail[c] = d
			}
		}
		if len(avail) >= 2 {
			in := map[string]any{"focus": p.Focus, "available": avail}
			if p.Objective != "" && p.Objective != p.Focus {
				in["objective"] = p.Objective
			}
			if s, err := makeSample(planPrompt, in, map[string][]string{"checks": p.Checks}); err == nil {
				samples = append(samples, s)
			}
		}
	}
	if p.Note != nil && len(p.Facts) > 0 {
		in := map[string]any{
			"focus":      p.Focus,
			"new_checks": p.Checks,
			"facts":      bare(p.Facts),
			"remaining":  p.Remaining,
		}
		if p.Objective != "" && p.Objective != p.Focus {
			in["objective"] = p.Objective
		}
		if s, err := makeSample(notePrompt, in, p.Note); err == nil {
			samples = append(samples, s)
		}
	}
	return samples
}

// seedCyberSamples builds deterministic, schema-verified defensive review examples from the embedded fixtures.
func seedCyberSamples(ctx context.Context) ([]sftSample, error) {
	all, err := fixtureFacts(ctx, evidence.Names)
	if err != nil {
		return nil, err
	}
	b := bare(all)
	allAvail := map[string]string{
		"inventory": descriptions["inventory"],
		"packages":  descriptions["packages"],
		"static":    descriptions["static"],
	}
	remInvStat := map[string]string{
		"inventory": descriptions["inventory"],
		"static":    descriptions["static"],
	}
	specs := []struct {
		sys        string
		user, asst any
	}{
		{
			planPrompt,
			map[string]any{"focus": "Identify a package with a recorded fix. Include its exact name and fixed version in the finding.", "available": allAvail},
			map[string][]string{"checks": {"packages"}},
		},
		{
			notePrompt,
			map[string]any{
				"focus":      "Identify a package with a recorded fix. Include its exact name and fixed version in the finding.",
				"new_checks": []string{"packages"},
				"facts":      evidence.Facts{"packages": b["packages"]},
				"remaining":  []string{"inventory", "static"},
			},
			Note{
				Finding:  "Upgrade fixture-library to 1.1 to resolve FIXTURE-1; 1 of 2 dependencies was skipped and remains unaudited.",
				Question: "Does the CycloneDX inventory record versions for skipped components?",
			},
		},
		{
			planPrompt,
			map[string]any{
				"objective": "Assess dependency audit coverage.",
				"focus":     "Check whether the SBOM inventory records versions and package URLs for all components.",
				"available": remInvStat,
			},
			map[string][]string{"checks": {"inventory"}},
		},
		{
			notePrompt,
			map[string]any{
				"objective":  "Assess dependency audit coverage.",
				"focus":      "Check whether the SBOM inventory records versions and package URLs for all components.",
				"new_checks": []string{"inventory"},
				"facts":      evidence.Facts{"packages": b["packages"], "inventory": b["inventory"]},
				"remaining":  []string{"static"},
			},
			Note{
				Finding:  "Inventory lists 2 components, but only 1 has a recorded version and purl, leaving a coverage gap.",
				Question: "Which unversioned local component is missing SBOM metadata?",
			},
		},
		{
			planPrompt,
			map[string]any{"focus": "Prioritize code warnings and package advisories together.", "available": allAvail},
			map[string][]string{"checks": {"packages", "static"}},
		},
		{
			notePrompt,
			map[string]any{
				"focus":      "Check static analysis severity distribution.",
				"new_checks": []string{"static"},
				"facts":      evidence.Facts{"static": b["static"]},
				"remaining":  []string{"inventory", "packages"},
			},
			Note{
				Finding:  "SARIF scan reports 1 warning and 0 errors, notes, or unspecified results.",
				Question: "Does the warning occur in code touching a vulnerable dependency?",
			},
		},
		{
			notePrompt,
			map[string]any{
				"focus":      "Assess exposure when the package audit export is missing.",
				"new_checks": []string{"packages"},
				"facts":      evidence.Facts{"packages": {Status: "missing"}},
				"remaining":  []string{"inventory", "static"},
			},
			Note{
				Finding:  "Package advisory exposure is unknown because pip-audit.json is missing on the guest.",
				Question: "Is an inventory export staged to verify installed components?",
			},
		},
	}
	var out []sftSample
	for _, sp := range specs {
		s, err := makeSample(sp.sys, sp.user, sp.asst)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// exportSFT validates, deduplicates, and writes Unsloth-ready conversational JSONL in compiled Go.
func exportSFT(ctx context.Context, packets []Packet, inPath string, seedFixtures bool, w io.Writer) (int, error) {
	seen := map[[32]byte]bool{}
	written := 0
	emit := func(s sftSample) error {
		if len(s.Conversations) < 2 {
			return fail("SFT sample must contain at least 2 conversation turns")
		}
		hasUser, hasAsst := false, false
		for _, turn := range s.Conversations {
			if turn.Role != "system" && turn.Role != "user" && turn.Role != "assistant" {
				return fail("invalid conversation role: " + turn.Role)
			}
			if strings.TrimSpace(turn.Content) == "" {
				return fail("empty conversation turn content")
			}
			if turn.Role == "user" {
				hasUser = true
			}
			if turn.Role == "assistant" {
				hasAsst = true
			}
		}
		if !hasUser || !hasAsst {
			return fail("SFT sample must include user and assistant turns")
		}
		raw, err := json.Marshal(s)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		if seen[sum] {
			return nil
		}
		seen[sum] = true
		if _, err := fmt.Fprintln(w, string(raw)); err != nil {
			return err
		}
		written++
		return nil
	}
	if seedFixtures {
		seeds, err := seedCyberSamples(ctx)
		if err != nil {
			return 0, err
		}
		for _, s := range seeds {
			if err := emit(s); err != nil {
				return written, err
			}
		}
	}
	for _, p := range packets {
		for _, s := range packetSamples(p) {
			if err := emit(s); err != nil {
				return written, err
			}
		}
	}
	if inPath != "" {
		f, err := os.Open(inPath)
		if err != nil {
			return written, err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var s sftSample
			if err := evidence.Strict([]byte(line), &s); err != nil {
				return written, fmt.Errorf("%s:%d: invalid SFT JSONL: %w", inPath, lineNo, err)
			}
			if err := emit(s); err != nil {
				return written, fmt.Errorf("%s:%d: %w", inPath, lineNo, err)
			}
		}
		if err := sc.Err(); err != nil {
			return written, err
		}
	}
	return written, nil
}
