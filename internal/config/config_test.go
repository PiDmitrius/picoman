package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestTargetSnapshotDoesNotShareGroupsBackingArray(t *testing.T) {
	cfg := &Config{
		HostDB:  t.TempDir() + "/hosts.json",
		Targets: map[string]Target{},
	}
	if err := cfg.UpsertTarget("host", Target{User: "u", Host: "host.example", Groups: []string{"a", "b", "c"}}); err != nil {
		t.Fatal(err)
	}
	snapshot, ok := cfg.Target("host")
	if !ok {
		t.Fatal("missing target")
	}
	if _, err := cfg.RemoveHostGroup("host", "b"); err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.AddHostGroup("host", "d"); err != nil {
		t.Fatal(err)
	}
	if got, want := snapshot.Groups, []string{"a", "b", "c"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("snapshot groups = %#v, want %#v", got, want)
	}
}

func TestAllTargetsSnapshotDoesNotShareGroupsBackingArray(t *testing.T) {
	cfg := &Config{
		HostDB:  t.TempDir() + "/hosts.json",
		Targets: map[string]Target{},
	}
	if err := cfg.UpsertTarget("host", Target{User: "u", Host: "host.example", Groups: []string{"a", "b", "c"}}); err != nil {
		t.Fatal(err)
	}
	snapshot := cfg.AllTargets()["host"]
	if _, err := cfg.RemoveHostGroup("host", "b"); err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.AddHostGroup("host", "d"); err != nil {
		t.Fatal(err)
	}
	if got, want := snapshot.Groups, []string{"a", "b", "c"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("snapshot groups = %#v, want %#v", got, want)
	}
}

func TestRemoveTargetDeletesHost(t *testing.T) {
	cfg := &Config{
		HostDB:  t.TempDir() + "/hosts.json",
		Targets: map[string]Target{},
	}
	if err := cfg.UpsertTarget("host", Target{User: "u", Host: "host.example"}); err != nil {
		t.Fatal(err)
	}
	if err := cfg.RemoveTarget("host"); err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.Target("host"); ok {
		t.Fatal("target still exists after RemoveTarget")
	}
	if err := cfg.RemoveTarget("host"); err == nil {
		t.Fatal("RemoveTarget accepted unknown host")
	}
}

func TestSetHostRemoteWorkDirPersistsAndClears(t *testing.T) {
	hostDB := t.TempDir() + "/hosts.json"
	cfg := &Config{
		HostDB:  hostDB,
		Targets: map[string]Target{},
	}
	if err := cfg.UpsertTarget("host", Target{User: "u", Host: "host.example"}); err != nil {
		t.Fatal(err)
	}
	target, err := cfg.SetHostRemoteWorkDir("host", "~/deploy")
	if err != nil {
		t.Fatal(err)
	}
	if target.RemoteWorkDir != "~/deploy" {
		t.Fatalf("RemoteWorkDir = %q, want ~/deploy", target.RemoteWorkDir)
	}
	data, err := os.ReadFile(hostDB)
	if err != nil {
		t.Fatal(err)
	}
	var db HostDB
	if err := json.Unmarshal(data, &db); err != nil {
		t.Fatal(err)
	}
	if got := db.Hosts["host"].RemoteWorkDir; got != "~/deploy" {
		t.Fatalf("saved RemoteWorkDir = %q, want ~/deploy", got)
	}

	target, err = cfg.SetHostRemoteWorkDir("host", "")
	if err != nil {
		t.Fatal(err)
	}
	if target.RemoteWorkDir != "" {
		t.Fatalf("RemoteWorkDir = %q, want empty", target.RemoteWorkDir)
	}
	data, err = os.ReadFile(hostDB)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]map[string]map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["hosts"]["host"]["remote_work_dir"]; ok {
		t.Fatal("remote_work_dir remained in hosts.json after clearing")
	}
}

func TestLoadHostDBIgnoresPerHostWorkDir(t *testing.T) {
	hostDB := t.TempDir() + "/hosts.json"
	if err := os.WriteFile(hostDB, []byte(`{
  "hosts": {
    "host": {
      "user": "u",
      "host": "host.example",
      "work_dir": "~/ignored"
    }
  }
}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{HostDB: hostDB}
	if err := LoadHostDB(cfg); err != nil {
		t.Fatal(err)
	}
	target, ok := cfg.Target("host")
	if !ok {
		t.Fatal("missing target")
	}
	if target.RemoteWorkDir != "" {
		t.Fatalf("RemoteWorkDir = %q, want empty", target.RemoteWorkDir)
	}
}

func TestSetLogLevelPersistsConfigField(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PICOMAN_CONFIG_DIR", dir)
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"tg_token":"token","loglevel":"all"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &Config{LogLevel: "all"}
	if err := cfg.SetLogLevel("chat"); err != nil {
		t.Fatal(err)
	}
	if got := cfg.LogLevel; got != "chat" {
		t.Fatalf("LogLevel = %q, want chat", got)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]string
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if got := raw["loglevel"]; got != "chat" {
		t.Fatalf("persisted loglevel = %q, want chat", got)
	}
	if got := raw["tg_token"]; got != "token" {
		t.Fatalf("unrelated config field changed: %q", got)
	}
}

func TestJumpChain(t *testing.T) {
	cfg := &Config{
		HostDB: t.TempDir() + "/hosts.json",
		Targets: map[string]Target{
			"a": {User: "u", Host: "a.example"},
			"b": {User: "u", Host: "b.example", Jump: "a"},
			"c": {User: "u", Host: "c.example", Jump: "b"},
		},
	}
	for name, want := range map[string][]string{"a": nil, "b": {"a"}, "c": {"a", "b"}} {
		got, err := cfg.JumpChain(name)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("JumpChain(%q) = %v, %v; want %v", name, got, err, want)
		}
	}
	if _, err := cfg.SetHostJump("a", "c"); err == nil {
		t.Fatal("jump cycle accepted")
	}
	if got, _ := cfg.Target("a"); got.Jump != "" {
		t.Fatalf("rejected jump kept: %q", got.Jump)
	}
	if _, err := cfg.SetHostJump("a", "a"); err == nil {
		t.Fatal("self jump accepted")
	}
	if _, err := cfg.SetHostJump("a", "missing"); err == nil {
		t.Fatal("unknown jump accepted")
	}
	if err := cfg.RemoveTarget("b"); err == nil {
		t.Fatal("removed a host used as jump")
	}
	if _, err := cfg.SetHostJump("c", ""); err != nil {
		t.Fatal(err)
	}
	if got, _ := cfg.JumpChain("c"); got != nil {
		t.Fatalf("cleared jump chain = %v", got)
	}
}

func TestJumpChainCycleAndDepth(t *testing.T) {
	cycle := map[string]Target{
		"a": {Jump: "b"},
		"b": {Jump: "c"},
		"c": {Jump: "b"},
	}
	if _, err := jumpChain(cycle, "a"); err == nil {
		t.Fatal("cycle not detected")
	}
	deep := map[string]Target{"h0": {}}
	for i := 1; i <= maxJumpDepth+1; i++ {
		deep[fmt.Sprintf("h%d", i)] = Target{Jump: fmt.Sprintf("h%d", i-1)}
	}
	if _, err := jumpChain(deep, fmt.Sprintf("h%d", maxJumpDepth)); err != nil {
		t.Fatalf("chain of max depth rejected: %v", err)
	}
	if _, err := jumpChain(deep, fmt.Sprintf("h%d", maxJumpDepth+1)); err == nil {
		t.Fatal("chain deeper than max accepted")
	}
	delete(deep, fmt.Sprintf("h%d", maxJumpDepth+1))
	deep["extra"] = Target{}
	for name, target := range deep {
		target.User, target.Host = "u", "host.example"
		deep[name] = target
	}
	cfg := &Config{HostDB: t.TempDir() + "/hosts.json", Targets: deep}
	if _, err := cfg.SetHostJump("h0", "extra"); err == nil {
		t.Fatal("jump that deepens a dependent chain beyond max accepted")
	}
	if got, _ := cfg.Target("h0"); got.Jump != "" {
		t.Fatalf("rejected jump kept: %q", got.Jump)
	}
}
