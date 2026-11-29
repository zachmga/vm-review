package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"vmreview/internal/evidence"
)

const (
	defaultWorker          = "local:inkling-2-mini"
	openRouterInklingModel = "openrouter:thinkingmachines/inkling-2-mini"
)

type endpoint struct{ key, url string }

var endpoints = map[string]endpoint{
	"openrouter": {"OPENROUTER_API_KEY", "https://openrouter.ai/api/v1/chat/completions"},
	"opencode":   {"OPENCODE_API_KEY", "https://opencode.ai/inference/openai/v1/chat/completions"},
	"anthropic":  {"ANTHROPIC_API_KEY", "https://api.anthropic.com/v1/messages"},
	"openai":     {"OPENAI_API_KEY", "https://api.openai.com/v1/chat/completions"},
	"gemini":     {"GEMINI_API_KEY", "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"},
}

// Usage is cumulative per model instance. Token counts are provider-reported.
type Usage struct {
	Model    string `json:"model"`
	Reported string `json:"reported_model,omitempty"`
	Calls    int    `json:"calls"`
	Metered  int    `json:"metered_calls"`
	Input    int    `json:"input_tokens"`
	Output   int    `json:"output_tokens"`
}

// model sends one instruction and a compact JSON payload, then strictly decodes the JSON answer into dst.
type model interface {
	ask(ctx context.Context, instructions string, data any, limit int, dst any) error
	usage() Usage
}

type provider struct {
	kind, name string
	target     endpoint
	client     *http.Client
	stats      Usage
}

var apiClient = &http.Client{
	Timeout:       45 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func live(spec string) (model, error) {
	kind, name, _ := strings.Cut(spec, ":")
	if strings.TrimSpace(name) == "" || len(name) > 160 {
		return nil, errors.New("expected provider:model with a model ID")
	}
	if kind == "local" {
		addr, err := url.Parse(os.Getenv("VMREVIEW_LOCAL_URL"))
		if err != nil || addr.Scheme != "http" || addr.User != nil || addr.RawQuery != "" ||
			addr.ForceQuery || addr.Fragment != "" || addr.EscapedPath() != "/v1/chat/completions" {
			return nil, errors.New("set VMREVIEW_LOCAL_URL to the loopback HTTP chat completions endpoint")
		}
		ip, err := netip.ParseAddr(addr.Hostname())
		if err != nil || !ip.IsLoopback() || ip.Zone() != "" {
			return nil, errors.New("the local inference endpoint requires a numeric loopback address")
		}
		return &provider{kind: kind, name: name, target: endpoint{url: addr.String()},
			client: apiClient, stats: Usage{Model: spec}}, nil
	}
	ep, ok := endpoints[kind]
	if !ok {
		return nil, errors.New("expected provider:model with a supported provider and model ID")
	}
	if os.Getenv(ep.key) == "" {
		return nil, fmt.Errorf("set %s on the controller", ep.key)
	}
	return &provider{kind: kind, name: name, target: ep, client: apiClient, stats: Usage{Model: spec}}, nil
}

func (p *provider) usage() Usage { return p.stats }

func (p *provider) ask(ctx context.Context, instructions string, data any, limit int, dst any) error {
	payload, err := json.Marshal(data)
	if err != nil {
		return err
	}
	key := os.Getenv(p.target.key)
	messages := []map[string]string{{"role": "user", "content": string(payload)}}
	body := map[string]any{"model": p.name}
	if p.kind == "anthropic" {
		body["system"] = instructions
		body["max_tokens"] = limit
	} else {
		messages = append([]map[string]string{{"role": "system", "content": instructions}}, messages...)
		if p.kind == "openai" {
			body["max_completion_tokens"] = limit
		} else {
			body["max_tokens"] = limit
		}
		if p.kind == "local" || (p.kind == "openrouter" && p.name == "thinkingmachines/inkling-2-mini") {
			body["response_format"] = map[string]string{"type": "json_object"}
		}
	}
	body["messages"] = messages
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.target.url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.kind == "anthropic" {
		req.Header.Set("x-api-key", key)
		req.Header.Set("anthropic-version", "2023-06-01")
	} else if p.target.key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	p.stats.Calls++
	p.stats.Reported = ""
	reply, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("%s connection failed", p.kind)
	}
	defer reply.Body.Close()
	if reply.StatusCode/100 != 2 {
		if p.kind == "local" {
			return fmt.Errorf("local inference returned HTTP %d; check the server log and model alias", reply.StatusCode)
		}
		return fmt.Errorf("%s returned HTTP %d. Check the key, model access and quota", p.kind, reply.StatusCode)
	}
	raw, err = io.ReadAll(io.LimitReader(reply.Body, 65537))
	if err != nil {
		return fmt.Errorf("%s connection failed", p.kind)
	}
	if len(raw) > 65536 {
		return errors.New("provider reply exceeded 64 KiB")
	}
	invalid := fmt.Errorf("%s returned an invalid JSON answer. Check the model and output cap", p.kind)
	var r struct {
		Model   string                     `json:"model"`
		Usage   map[string]json.RawMessage `json:"usage"`
		Choices []struct {
			Message struct {
				Content *string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if json.Unmarshal(raw, &r) != nil {
		return invalid
	}
	if len(r.Model) <= 160 {
		p.stats.Reported = r.Model
	}
	in, out, text := "prompt_tokens", "completion_tokens", ""
	if p.kind == "anthropic" {
		in, out = "input_tokens", "output_tokens"
		for _, b := range r.Content {
			if b.Type == "text" {
				text += b.Text
			}
		}
	} else if len(r.Choices) > 0 && r.Choices[0].Message.Content != nil {
		text = *r.Choices[0].Message.Content
	} else {
		return invalid
	}
	var i, o int
	if json.Unmarshal(r.Usage[in], &i) == nil && json.Unmarshal(r.Usage[out], &o) == nil && i >= 0 && o >= 0 {
		p.stats.Metered++
		p.stats.Input += i
		p.stats.Output += o
	}
	if evidence.Strict([]byte(unfence(text)), dst) != nil {
		return invalid
	}
	return nil
}

// unfence removes one surrounding Markdown code fence, which some models add despite JSON-only instructions.
// Accepting it avoids paying for a retry.
func unfence(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "```") || !strings.HasSuffix(s, "```") || len(s) < 6 {
		return s
	}
	s = strings.TrimSuffix(s[3:], "```")
	if nl := strings.IndexByte(s, '\n'); nl >= 0 && !strings.ContainsAny(s[:nl], "{[") {
		s = s[nl+1:]
	}
	return strings.TrimSpace(s)
}
