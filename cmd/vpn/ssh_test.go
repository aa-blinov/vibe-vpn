package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aa-blinov/vibe-vpn/internal/config"
)

func TestBuildSSHArgs(t *testing.T) {
	got, err := buildSSHArgs([]string{"ubuntu@10.77.0.1", "-p", "2222", "hostname"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ubuntu@10.77.0.1", "-p", "2222", "hostname"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("args:\n got %v\nwant %v", got, want)
	}
	for _, bad := range [][]string{
		nil,
		{""},
		{"-oProxyCommand=evil"},
		{"user@host name"},
	} {
		if _, err := buildSSHArgs(bad); err == nil {
			t.Errorf("args %v should be rejected", bad)
		}
	}
}

func TestEnsureTunnelAlreadyUp(t *testing.T) {
	spawned := false
	cc := &config.Client{Ctl: "/tmp/vibe.sock"}
	err := ensureTunnel(cc, "client.yaml", time.Second,
		func(string) (string, error) { return "role=client ...", nil },
		func(*config.Client, string) (int, string, error) {
			spawned = true
			return 0, "", nil
		})
	if err != nil || spawned {
		t.Fatalf("already-up tunnel must not spawn: err=%v spawned=%v", err, spawned)
	}
}

func TestEnsureTunnelSpawnsAndWaits(t *testing.T) {
	cc := &config.Client{Ctl: "/tmp/vibe.sock"}
	calls := 0
	err := ensureTunnel(cc, "client.yaml", 5*time.Second,
		func(string) (string, error) {
			calls++
			if calls < 3 {
				return "", errors.New("connection refused")
			}
			return "role=client ...", nil
		},
		func(*config.Client, string) (int, string, error) { return 4242, "/tmp/vibe.sock.log", nil })
	if err != nil {
		t.Fatalf("ensure after spawn: %v", err)
	}
	if calls < 3 {
		t.Fatalf("expected polling, got %d query calls", calls)
	}
}

func TestEnsureTunnelTimeoutShowsLogTail(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "client.log")
	if err := os.WriteFile(logPath, []byte("line1\nAccess is denied\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cc := &config.Client{Ctl: "/tmp/vibe.sock"}
	err := ensureTunnel(cc, "client.yaml", 300*time.Millisecond,
		func(string) (string, error) { return "", errors.New("connection refused") },
		func(*config.Client, string) (int, string, error) { return 4242, logPath, nil })
	if err == nil {
		t.Fatal("expected a timeout error")
	}
	if !strings.Contains(err.Error(), "Access is denied") {
		t.Fatalf("error should include the daemon log tail, got: %v", err)
	}
}

func TestEnsureTunnelSpawnFailure(t *testing.T) {
	cc := &config.Client{Ctl: "/tmp/vibe.sock"}
	err := ensureTunnel(cc, "client.yaml", time.Second,
		func(string) (string, error) { return "", errors.New("connection refused") },
		func(*config.Client, string) (int, string, error) { return 0, "", errors.New("boom") })
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("spawn failure should propagate: %v", err)
	}
}
