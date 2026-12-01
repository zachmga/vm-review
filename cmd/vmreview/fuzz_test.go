package main

import (
	"testing"
	"unicode/utf8"
)

func FuzzUnfenceAndShort(f *testing.F) {
	f.Add("```json\n{\"checks\":[\"packages\"]}\n```")
	f.Add("```\n{\"a\":1}```")
	f.Add("plain single line")
	f.Add("line1\nline2")
	f.Add("")

	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 16<<10 {
			return
		}
		_ = unfence(s)
		if out, err := short(s, 200, true); err == nil {
			if utf8.RuneCountInString(out) > 200 {
				t.Fatalf("short returned %d runes > 200", utf8.RuneCountInString(out))
			}
		}
	})
}
