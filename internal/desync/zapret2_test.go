package desync

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestValidateStrategy(t *testing.T) {
	valid := []string{
		"multisplit:pos=1",
		"multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda:optional=1",
		"fake:blob=tls_google:repeats=6:optional=1",
		"fakedsplit:pos=2:repeats=6",
	}
	for _, s := range valid {
		if err := ValidateStrategy(s); err != nil {
			t.Errorf("strategy %q should validate: %v", s, err)
		}
	}
	invalid := []string{
		"",
		"-multisplit:pos=1",
		"multisplit:pos=1 --lua-desync=fake",
		"multisplit:pos=1;rm",
		"multisplit:$(reboot)",
		"multi split",
		"multisplit:pos=1\n",
	}
	for _, s := range invalid {
		if err := ValidateStrategy(s); err == nil {
			t.Errorf("strategy %q should be rejected", s)
		}
	}
	for _, p := range Presets {
		if err := ValidateStrategy(p); err != nil {
			t.Errorf("preset %q must validate: %v", p, err)
		}
	}
}

func TestBuildZapret2LinuxArgs(t *testing.T) {
	got := buildZapret2LinuxArgs(8443, 7, "/opt/zapret2/lua", "multisplit:pos=1", true)
	want := []string{
		"--filter-tcp=8443",
		"--qnum=7",
		"--lua-init=@" + filepath.Join("/opt/zapret2/lua", "blobs.lua"),
		"--lua-init=@" + filepath.Join("/opt/zapret2/lua", "zapret-lib.lua"),
		"--lua-init=@" + filepath.Join("/opt/zapret2/lua", "zapret-antidpi.lua"),
		"--lua-desync=multisplit:pos=1",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("linux zapret2 args:\n got %v\nwant %v", got, want)
	}

	got = buildZapret2LinuxArgs(443, 0, "/lua", "fake:blob=x", false)
	for _, a := range got {
		if a == "--lua-init=@"+filepath.Join("/lua", "blobs.lua") {
			t.Fatalf("blobs.lua must be omitted when absent: %v", got)
		}
	}
}

func TestBuildZapret2WindowsArgs(t *testing.T) {
	got := buildZapret2WindowsArgs(8443, `C:\zapret\lua`, "multisplit:pos=1", true)
	want := []string{
		"--wf-tcp-out=8443",
		"--filter-tcp=8443",
		"--lua-init=@" + filepath.Join(`C:\zapret\lua`, "blobs.lua"),
		"--lua-init=@" + filepath.Join(`C:\zapret\lua`, "zapret-lib.lua"),
		"--lua-init=@" + filepath.Join(`C:\zapret\lua`, "zapret-antidpi.lua"),
		"--lua-desync=multisplit:pos=1",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("windows zapret2 args:\n got %v\nwant %v", got, want)
	}
}

func TestBuildLegacyWindowsArgs(t *testing.T) {
	got := buildLegacyWindowsArgs(8443, "split2", "2", "")
	want := []string{
		"--wf-tcp-out=8443",
		"--filter-tcp=8443",
		"--dpi-desync=split2",
		"--dpi-desync-split-pos=2",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("windows legacy args:\n got %v\nwant %v", got, want)
	}
}

func TestCheckLuaDir(t *testing.T) {
	if err := checkLuaDir(""); err == nil {
		t.Fatal("empty lua dir must be an error")
	}
	dir := t.TempDir()
	if err := checkLuaDir(dir); err == nil {
		t.Fatal("missing lua files must be an error")
	}
	for _, name := range []string{"zapret-lib.lua", "zapret-antidpi.lua"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("-- test\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkLuaDir(dir); err != nil {
		t.Fatalf("complete lua dir should pass: %v", err)
	}
	if hasBlobs(dir) {
		t.Fatal("blobs.lua absent: hasBlobs must be false")
	}
}
