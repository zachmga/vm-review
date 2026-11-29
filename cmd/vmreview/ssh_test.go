package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"vmreview/fixtures"
	"vmreview/internal/evidence"
)

// TestLoopbackSSH runs a real two-round review through a temporary, loopback-only, key-pinned sshd
// whose forced command is the Go guest binary. Set VMREVIEW_SSH_SMOKE=1 on Linux with sshd installed.
func TestLoopbackSSH(t *testing.T) {
	if os.Getenv("VMREVIEW_SSH_SMOKE") != "1" {
		t.Skip("set VMREVIEW_SSH_SMOKE=1 to run the loopback sshd test")
	}
	sshd := os.Getenv("VMREVIEW_TEST_SSHD")
	if sshd == "" {
		sshd = "sshd"
	}
	sshd, err := exec.LookPath(sshd)
	if err != nil {
		t.Fatal("put sshd on PATH or set VMREVIEW_TEST_SSHD to run the loopback test")
	}
	home, _ := os.UserHomeDir()
	// sshd checks the ownership of each authorized_keys ancestor up to the user's home.
	tmp, err := os.MkdirTemp(home, ".vmreview-ssh-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	me, _ := user.Current()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"server", "client"} {
		out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(tmp, name)).CombinedOutput()
		if err != nil {
			t.Fatalf("ssh-keygen: %v %s", err, out)
		}
	}
	reports := filepath.Join(tmp, "vmreview", "reports")
	must(os.MkdirAll(reports, 0o755))
	for _, name := range evidence.Files {
		raw, _ := fixtures.Read(name)
		must(os.WriteFile(filepath.Join(reports, name), raw, 0o644))
	}
	build := exec.Command("go", "build", "-o", filepath.Join(tmp, "vmreview", "vmreview-guest"), "vmreview/cmd/vmreview-guest")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build guest: %v %s", err, out)
	}
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	port := probe.Addr().(*net.TCPAddr).Port
	probe.Close()
	pub, _ := os.ReadFile(filepath.Join(tmp, "client.pub"))
	must(os.WriteFile(filepath.Join(tmp, "authorized_keys"),
		[]byte(fmt.Sprintf("restrict,command=\"cd %s && vmreview/vmreview-guest\" %s", filepath.Base(tmp), pub)), 0o600))
	serverPub, _ := os.ReadFile(filepath.Join(tmp, "server.pub"))
	known := filepath.Join(tmp, "known_hosts")
	must(os.WriteFile(known, []byte(fmt.Sprintf("[127.0.0.1]:%d %s", port, serverPub)), 0o600))
	config := filepath.Join(tmp, "client.conf")
	must(os.WriteFile(config, []byte(fmt.Sprintf(`Host fixture
    HostName 127.0.0.1
    Port %d
    User %s
    IdentityFile %s/client
    IdentitiesOnly yes
    UserKnownHostsFile %s
    GlobalKnownHostsFile none
    StrictHostKeyChecking yes
    BatchMode yes
`, port, me.Username, tmp, known)), 0o600))
	serverConfig := filepath.Join(tmp, "server.conf")
	must(os.WriteFile(serverConfig, []byte(fmt.Sprintf(`ListenAddress 127.0.0.1
Port %d
HostKey %s/server
PidFile %s/sshd.pid
AuthorizedKeysFile %s/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
AllowUsers %s
DisableForwarding yes
PermitTTY no
`, port, tmp, tmp, tmp, me.Username)), 0o600))
	var log bytes.Buffer
	server := exec.Command(sshd, "-D", "-e", "-f", serverConfig)
	server.Stdout, server.Stderr = &log, &log
	must(server.Start())
	defer func() {
		server.Process.Kill()
		server.Wait()
		if t.Failed() {
			t.Log(log.String())
		}
	}()
	for i := 0; ; i++ {
		if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond); err == nil {
			c.Close()
			break
		}
		if i == 100 {
			t.Fatal("sshd did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}

	fetch := sshCollector("fixture", config)
	s, _ := openStore(":memory:", "fixture")
	defer s.close()
	p, reason, err := runRounds(bg, newFixture, &fixtureModel{}, fetch, "Audit packages", "Review advisories",
		nil, 2, options{}, s.save)
	if err != nil || reason != "round_limit" {
		t.Fatalf("%s %v", reason, err)
	}
	if p.Facts["packages"].Metrics["fix_available"] != 1 || p.Facts["inventory"].Metrics["components"] != 2 {
		t.Fatalf("facts = %v", p.Facts)
	}
	rs, _ := openStore(filepath.Join(tmp, "relay.sqlite3"), "fixture")
	defer rs.close()
	r := newRelay(rs, newFixture, fetch)
	first, err := r.run(bg, request{ID: "audit", Focus: "Check advisories"})
	must(err)
	guided, err := r.run(bg, request{ID: "inventory", Focus: "Inspect inventory coverage", Parent: &first.ID})
	must(err)
	if !reflect.DeepEqual(guided.Facts, p.Facts) {
		t.Fatalf("relay facts %v != %v", guided.Facts, p.Facts)
	}
	all, err := fetch(bg, []string{"static", "packages", "inventory"})
	if err != nil || all["static"].Metrics["warning"] != 1 {
		t.Fatalf("one request for all checks: %v %v", all, err)
	}
	var out, errOut bytes.Buffer
	if code := run(bg, []string{"check-ssh", "--host", "fixture", "--ssh-config", config}, nil, &out, &errOut); code != 0 ||
		strings.TrimSpace(out.String()) != `{"inventory":"ok","packages":"ok","static":"ok"}` {
		t.Fatalf("check-ssh %d %s %s", code, out.String(), errOut.String())
	}
	denied := exec.Command("ssh", "-F", config, "fixture", "pwd")
	if stdout, err := denied.Output(); err == nil || len(stdout) != 0 {
		t.Fatalf("forced command allowed another command: %v %q", err, stdout)
	}
	must(os.WriteFile(known, nil, 0o600))
	if _, err := fetch(bg, []string{"inventory"}); err == nil {
		t.Fatal("SSH accepted an unpinned host key")
	}
}
