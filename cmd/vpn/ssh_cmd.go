package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/aa-blinov/vibe-vpn/internal/config"
	"github.com/aa-blinov/vibe-vpn/internal/ctl"
)

// runSSH is `vibe-vpn ssh [flags] [user@]host [ssh-args...]`: make sure
// the tunnel from -config is up (starting the client daemon when it is
// not), then replace the foreground with the system ssh binary. All
// arguments after the flags are passed to ssh verbatim, destination
// first. Without -config it is a thin ssh wrapper that only execs ssh.
//
// Examples:
//
//	vibe-vpn ssh -config client.yaml ubuntu@10.77.0.1
//	vibe-vpn ssh -config client.yaml -- ubuntu@server.example.com -i ~/.ssh/id_ed25519
//
// Starting the daemon needs the same privileges as running the client
// (root on Linux, Administrator on Windows, or an installed service);
// when the spawn cannot work the daemon log tail is shown so the reason
// is visible instead of a bare timeout.
func runSSH(args []string) error {
	fs := flag.NewFlagSet("ssh", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "client YAML configuration; its tunnel is started when not running")
	noTunnel := fs.Bool("no-tunnel", false, "do not ensure the tunnel is up, just exec ssh")
	waitS := fs.Int("wait", 15, "seconds to wait for a freshly started tunnel daemon")
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		return fmt.Errorf("ssh: usage: vibe-vpn ssh [-config client.yaml] [--] [user@]host [ssh-args...]")
	}
	sshArgs, err := buildSSHArgs(rest)
	if err != nil {
		return err
	}

	if *cfgPath != "" && !*noTunnel {
		if err := ensureTunnelForSSH(*cfgPath, time.Duration(*waitS)*time.Second); err != nil {
			return err
		}
	}

	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		return fmt.Errorf("ssh: no ssh binary found in PATH (install OpenSSH client): %w", err)
	}
	cmd := exec.Command(sshPath, sshArgs...) // #nosec G702 G204 -- fixed ssh binary; args are the operator's own on their terminal
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			// ssh's own exit status (remote command result, connection
			// failure) is the result of this command; do not add a
			// second error line from vibe-vpn on top of ssh output.
			os.Exit(ee.ExitCode())
		}
		return fmt.Errorf("ssh: %w", err)
	}
	return nil
}

// buildSSHArgs validates the destination (first argument) and returns
// the argv for ssh unchanged otherwise. The destination must not look
// like a flag: ssh would parse it as an option (e.g. -oProxyCommand),
// which is never the intent of the first positional here. Everything
// is passed as argv, never through a shell.
func buildSSHArgs(rest []string) ([]string, error) {
	if len(rest) == 0 {
		return nil, fmt.Errorf("ssh: missing destination")
	}
	dest := rest[0]
	if dest == "" || strings.HasPrefix(dest, "-") {
		return nil, fmt.Errorf("ssh: invalid destination %q", dest)
	}
	if strings.ContainsAny(dest, " \t\r\n") {
		return nil, fmt.Errorf("ssh: destination %q contains whitespace", dest)
	}
	out := make([]string, len(rest))
	copy(out, rest)
	return out, nil
}

// ensureTunnelForSSH loads the config and makes sure a client daemon
// answering on its ctl socket exists, starting one when needed.
func ensureTunnelForSSH(cfgPath string, wait time.Duration) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	cc := cfg.Client
	if cc == nil {
		return fmt.Errorf("ssh: config file has no client section")
	}
	if err := cc.Validate(); err != nil {
		return err
	}
	if cc.Ctl == "" {
		return fmt.Errorf("ssh: cannot ensure the tunnel: the config sets no ctl: socket (set ctl: or pass -no-tunnel)")
	}
	return ensureTunnel(cc, cfgPath, wait, ctl.Query, spawnClientDaemon)
}

// ensureTunnel is the testable core: query the ctl socket, spawn the
// daemon when down, then poll until it answers or the wait expires.
// On expiry the daemon log tail is included so privilege failures
// (non-admin Windows, missing sudo on Linux) are self-explaining.
func ensureTunnel(cc *config.Client, cfgPath string, wait time.Duration,
	query func(string) (string, error),
	spawn func(*config.Client, string) (int, string, error)) error {

	if _, err := query(cc.Ctl); err == nil {
		return nil
	}
	pid, logPath, err := spawn(cc, cfgPath)
	if err != nil {
		return fmt.Errorf("ssh: starting the tunnel client: %w", err)
	}
	fmt.Fprintf(os.Stderr, "ssh: tunnel client started (pid %d), waiting for it to answer on %s...\n", pid, cc.Ctl)
	deadline := time.Now().Add(wait)
	for {
		if _, err := query(cc.Ctl); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("ssh: tunnel client did not come up within %s; last log lines from %s:\n%s", wait, logPath, tailLines(logPath, 8))
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func tailLines(path string, n int) string {
	raw, err := os.ReadFile(path) // #nosec G304 -- path is <ctl>.log from the operator's config/socket
	if err != nil {
		return "(log unreadable: " + err.Error() + ")"
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
