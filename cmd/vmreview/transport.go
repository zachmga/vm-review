package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"vmreview/internal/evidence"
)

var hostPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

func validHost(host string) error {
	if !hostPattern.MatchString(host) {
		return fail("Use a host alias from your local SSH config.")
	}
	return nil
}

// cappedBuffer refuses output past 8 KiB so a misbehaving guest cannot grow controller memory.
type cappedBuffer struct {
	bytes.Buffer
	over bool
}

func (w *cappedBuffer) Write(b []byte) (int, error) {
	if len(b) > 8192-w.Len() {
		w.over = true
		return 0, errors.New("SSH response exceeded 8 KiB")
	}
	return w.Buffer.Write(b)
}

var sshOptions = []string{
	"BatchMode=yes", "StrictHostKeyChecking=yes", "ForwardAgent=no", "ClearAllForwardings=yes",
	"ForwardX11=no", "PermitLocalCommand=no", "ControlPath=none", "ConnectTimeout=8",
}

// scrubbedEnv removes provider keys so they never reach the ssh process.
func scrubbedEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		secret := false
		for _, ep := range endpoints {
			if strings.EqualFold(name, ep.key) {
				secret = true
				break
			}
		}
		if !secret {
			env = append(env, kv)
		}
	}
	return env
}

// sshCollector sends every requested check in a single OpenSSH request to the forced-command reader.
func sshCollector(host, config string) collector {
	return func(ctx context.Context, checks []string) (evidence.Facts, error) {
		if err := validHost(host); err != nil {
			return nil, err
		}
		if err := evidence.Checks(checks, len(evidence.Names)); err != nil {
			return nil, fail("invalid check request")
		}
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		args := []string{}
		if config != "" {
			args = append(args, "-F", config)
		}
		args = append(args, "-T")
		for _, o := range sshOptions {
			args = append(args, "-o", o)
		}
		args = append(args, host, "vmreview-v1")
		cmd := exec.CommandContext(ctx, "ssh", args...)
		cmd.WaitDelay = time.Second
		cmd.Env = scrubbedEnv()
		request, _ := json.Marshal(map[string][]string{"checks": checks})
		cmd.Stdin = bytes.NewReader(request)
		var out cappedBuffer
		cmd.Stdout = &out
		if err := cmd.Run(); err != nil {
			if out.over {
				return nil, fail("SSH response exceeded 8 KiB.")
			}
			var missing *exec.Error
			if errors.As(err, &missing) {
				return nil, fail("Could not start the OpenSSH client. Put ssh on PATH.")
			}
			return nil, fail("SSH check failed. Verify the host key, guest account and forced command.")
		}
		var facts evidence.Facts
		if evidence.Strict(out.Bytes(), &facts) != nil {
			return nil, fail("Guest returned invalid JSON.")
		}
		if err := evidence.Validate(checks, facts); err != nil {
			return nil, fail(err.Error())
		}
		return facts, nil
	}
}
