package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// runService manages the Windows client service: a LocalSystem service
// running `vibe-vpn client`, so the tunnel (and its Wintun adapter and
// routes) comes up at boot without an interactive Administrator console.
// Linux keeps using the shipped systemd units; this verb is Windows-only
// and says so elsewhere. The sc.exe calls live in service_windows.go.
func runService(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("service: usage: vibe-vpn service install|uninstall|status -config client.yaml")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "install", "uninstall", "status":
	default:
		return fmt.Errorf("service: unknown subcommand %q (want: install, uninstall, status)", sub)
	}

	fs := flag.NewFlagSet("service "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to the client YAML configuration")
	name := fs.String("name", "vibe-vpn", "service name")
	start := fs.Bool("start", true, "install: start the service after creating it")
	_ = fs.Parse(rest)

	if !validServiceName(*name) {
		return fmt.Errorf("service: invalid service name %q", *name)
	}
	switch sub {
	case "status":
		return platformServiceStatus(*name)
	case "uninstall":
		return platformServiceUninstall(*name)
	}

	// install
	if *cfgPath == "" {
		return fmt.Errorf("service install: -config is required")
	}
	cfgAbs, err := filepath.Abs(*cfgPath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(cfgAbs); err != nil { // #nosec G703 -- operator's own config path from -config
		return fmt.Errorf("service install: config: %w", err)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exeAbs, err := filepath.Abs(exe); err == nil {
		exe = exeAbs
	}
	if err := platformServicePrecheck(exe); err != nil {
		return err
	}
	binPath := serviceBinPath(exe, cfgAbs)
	if err := platformServiceInstall(*name, binPath); err != nil {
		return err
	}
	fmt.Printf("service %q installed (client config %s)\n", *name, cfgAbs)
	if *start {
		if err := platformServiceStart(*name); err != nil {
			return fmt.Errorf("service installed but not started: %w (start it with: sc start %s)", err, *name)
		}
		fmt.Printf("service %q started\n", *name)
	}
	return nil
}

// looksLikeServiceExists recognises the sc.exe "already exists" failure
// so install can degrade into reconfigure-and-start. That is what makes
// `service install` idempotent enough for a Connect button to call it.
func looksLikeServiceExists(out string) bool {
	return strings.Contains(strings.ToLower(out), "already exists")
}

var serviceNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)

func validServiceName(s string) bool { return serviceNameRe.MatchString(s) }

// clientArgsFromService turns the service process's own command line
// into the argument list runClientCtx expects. SCM does NOT forward
// the tokens after the binary path in binPath as ServiceMain
// arguments (those only arrive when StartService is called with
// explicit arguments), but they are present in os.Args since the
// installer registers: <exe> client --config <path>. So: drop the
// program name (or service name), then the leading "client" verb.
func clientArgsFromService(args []string) []string {
	rest := args
	if len(rest) > 0 {
		rest = rest[1:]
	}
	if len(rest) > 0 && rest[0] == "client" {
		rest = rest[1:]
	}
	return rest
}

// serviceBinPath quotes both paths: sc.exe binPath is a single string
// the Service Control Manager re-parses, and install paths routinely
// contain spaces.
func serviceBinPath(exe, cfgAbs string) string {
	return fmt.Sprintf(`"%s" client --config "%s"`, exe, cfgAbs)
}
