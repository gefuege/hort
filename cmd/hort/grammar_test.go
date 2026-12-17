package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gefuege/hort/internal/vault"
)

// hortStdin runs the CLI with stdin, for --value-stdin.
func hortStdin(t *testing.T, home, stdin string, args ...string) cliResult {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = []string{"HOME=" + home, "USERPROFILE=" + home, "HORT_TEST_RUN_CLI=1", passphrase}
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return cliResult{stdout.String(), stderr.String(), cmd.ProcessState.ExitCode()}
}

func newVault(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	hortOK(t, home, "init", "--server", offlineServer)
	return home
}

func TestCLIGetSetDeleteWithFields(t *testing.T) {
	home := newVault(t)
	set := hortOK(t, home, "set", "db", "--value", "default", "--description", "database")
	if set.stdout != "" {
		t.Fatalf("set: %+v", set)
	}
	set = hortOK(t, home, "set", "db", "password", "--value", "pw-prod", "--env", "prod", "--context", "heine")
	if set.stdout != "" {
		t.Fatalf("set with field: %+v", set)
	}
	if got := hortStdin(t, home, "from-stdin", "set", "db", "token", "--value-stdin"); got.code != 0 || got.stdout != "" {
		t.Fatalf("set --value-stdin: %+v", got)
	}
	wantStdout(t, hort(t, home, "get", "db"), "default")
	wantStdout(t, hort(t, home, "get", "db", "password", "--env", "prod", "--context", "heine"), "pw-prod")
	wantStdout(t, hort(t, home, "get", "db", "password", "-e", "prod", "-c", "heine"), "pw-prod")
	wantStdout(t, hort(t, home, "get", "db", "token"), "from-stdin")
	// No fallback from a missing field to the default field.
	wantError(t, hort(t, home, "get", "db", "missing"), 1, "not found")
	wantError(t, hort(t, home, "get", "db", "password"), 1, "not found")

	// delete NAME FIELD removes only that value; without all three the entry goes.
	got := hortOK(t, home, "delete", "db", "token")
	if got.stdout != "" || !strings.Contains(got.stderr, "Deleted.") {
		t.Fatalf("delete: %+v", got)
	}
	wantError(t, hort(t, home, "get", "db", "token"), 1, "not found")
	wantStdout(t, hort(t, home, "get", "db"), "default")
	wantError(t, hort(t, home, "delete", "db", "token"), 1, "no value")
	hortOK(t, home, "delete", "db", "password", "--env", "prod", "--context", "heine")
	wantError(t, hort(t, home, "get", "db", "password", "--env", "prod", "--context", "heine"), 1, "not found")
	hortOK(t, home, "delete", "db")
	wantError(t, hort(t, home, "get", "db"), 1, "not found")
	wantError(t, hort(t, home, "delete", "db"), 1, "not found")
}

func TestCLIListDescribeSearchHistory(t *testing.T) {
	home := newVault(t)
	hortOK(t, home, "set", "db", "--value", "v-default", "--description", "main database")
	hortOK(t, home, "set", "db", "password", "--value", "v-pw", "--env", "prod")
	hortOK(t, home, "set", "api-key", "--value", "v-key")

	var list []map[string]any
	out := hortOK(t, home, "list", "--json")
	if err := json.Unmarshal([]byte(out.stdout), &list); err != nil || len(list) != 2 || out.stderr != "" {
		t.Fatalf("list --json: %v, %+v", err, out)
	}
	db := list[1]
	if db["name"] != "db" || db["description"] != "main database" || len(db["fields"].([]any)) != 2 || len(db["variants"].([]any)) != 2 {
		t.Fatalf("db entry: %v", db)
	}
	if text := hortOK(t, home, "list"); !strings.Contains(text.stdout, "db") || !strings.Contains(text.stdout, "[fields: default, password]") || strings.Contains(text.stdout+text.stderr, "v-pw") {
		t.Fatalf("list: %+v", text)
	}

	var one map[string]any
	err := json.Unmarshal([]byte(hortOK(t, home, "describe", "db", "--json").stdout), &one)
	fields, _ := one["fields"].([]any)
	variants, _ := one["variants"].([]any)
	if err != nil || one["name"] != "db" || one["description"] != "main database" || len(fields) != 2 || fields[0] != "default" || fields[1] != "password" || len(variants) != 2 {
		t.Fatalf("describe --json: %v %v", err, one)
	}
	if text := hortOK(t, home, "describe", "db"); !strings.Contains(text.stdout, "db") || !strings.Contains(text.stdout, "password") || strings.Contains(text.stdout+text.stderr, "v-default") || strings.Contains(text.stdout+text.stderr, "v-pw") {
		t.Fatalf("describe: %+v", text)
	}
	wantError(t, hort(t, home, "describe", "nope"), 1, "not found")

	var found []map[string]any
	if err := json.Unmarshal([]byte(hortOK(t, home, "search", "main", "database", "--json").stdout), &found); err != nil || len(found) != 1 || found[0]["name"] != "db" {
		t.Fatalf("search: %v %v", err, found)
	}
	if text := hortOK(t, home, "search", "password"); !strings.Contains(text.stdout, "db") || strings.Contains(text.stdout, "api-key") {
		t.Fatalf("search by field: %+v", text)
	}
	var empty []map[string]any
	emptyOut := hortOK(t, home, "search", "zzz", "--json")
	if err := json.Unmarshal([]byte(emptyOut.stdout), &empty); err != nil || empty == nil || len(empty) != 0 || emptyOut.stderr != "" {
		t.Fatalf("search empty --json: %v %+v", err, emptyOut)
	}
	hortOK(t, home, "search", "zzz")

	var history struct {
		Name      string
		Revisions []map[string]any
	}
	if err := json.Unmarshal([]byte(hortOK(t, home, "history", "db", "--json").stdout), &history); err != nil || history.Name != "db" || len(history.Revisions) != 3 {
		t.Fatalf("history --json: %v %+v", err, history)
	}
	rev := history.Revisions[2]
	if rev["op"] != "set" || rev["field"] != "password" || rev["env"] != "prod" || rev["context"] != "*" || rev["value"] != "v-pw" || rev["recorded_at"] == nil || rev["id"] == "" {
		t.Fatalf("history revision: %v", rev)
	}
	if text := hortOK(t, home, "history", "db"); !strings.Contains(text.stdout, `field="password"`) || !strings.Contains(text.stdout, `value="v-pw"`) {
		t.Fatalf("history: %+v", text)
	}
}

func TestCLIValidatesNewWrites(t *testing.T) {
	home := newVault(t)
	for _, args := range [][]string{
		{"set", "my name", "--value", "v"},
		{"set", "ok", "Bad_Field", "--value", "v"},
		{"set", "ok", "--value", "v", "--env", "a:b"},
		{"set", "ok", "--value", "v", "--context", "a b"},
		{"set", "ok", "--value", "v", "--env", "pr*"},
	} {
		got := hort(t, home, args...)
		if got.code != 1 || got.stdout != "" || got.stderr == "" || len(got.stderr) > 200 {
			t.Errorf("%.40v: %+v", args, got)
		}
	}
	// Values near the limit go through stdin: Windows caps a command line at 32767 characters.
	if got := hortStdin(t, home, strings.Repeat("x", 48<<10+1), "set", "ok", "--value-stdin"); got.code != 1 || got.stdout != "" || got.stderr == "" || len(got.stderr) > 200 {
		t.Errorf("value over the limit: %+v", got)
	}
	// A name starting with - needs the -- separator, and is still refused as a name.
	wantError(t, hort(t, home, "set", "--value", "v", "--", "-lead"), 1, "must not start with -")
	if got := hortStdin(t, home, strings.Repeat("x", 48<<10), "set", "ok", "--value-stdin"); got.code != 0 {
		t.Fatalf("set at the limit: %+v", got)
	}
	if got := hortOK(t, home, "get", "ok"); len(got.stdout) != 48<<10 {
		t.Fatalf("value at the limit: %d bytes", len(got.stdout))
	}
	wantError(t, hort(t, home, "set", "ok"), 1, "--value or --value-stdin")
}

func TestCLIRemovedRootGrammar(t *testing.T) {
	home := newVault(t)
	for _, args := range [][]string{
		{"--secret", "x"}, {"--set-secret", "x", "--value", "v"}, {"--list"}, {"--describe", "x"}, {"--delete", "x"}, {"token"}, {"source", "list"},
	} {
		got := hort(t, home, args...)
		if got.code != 1 || got.stdout != "" || got.stderr == "" {
			t.Errorf("%v: %+v", args, got)
		}
	}
}

func TestCLILockedExitCodeForNewCommands(t *testing.T) {
	home := newVault(t)
	hortOK(t, home, "set", "t", "--value", "v")
	hortOK(t, home, "lock")
	for _, args := range [][]string{{"get", "t"}, {"set", "t", "--value", "v"}, {"delete", "t"}, {"list"}, {"describe", "t"}, {"search", "t"}, {"history", "t"}, {"migrate-fields"}} {
		wantError(t, hort(t, home, args...), 2, "")
	}
	// take stops at the locked vault before any request to the link's origin.
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	srv.StartTLS()
	defer srv.Close()
	link := srv.URL + "/s/f7e378be5e1360ac446b6dbd3b643873#fRpqFV2dHzW-gAka-zk53O9k4jCGRmgIvHgJE1E8V6A"
	wantError(t, hortStdin(t, home, "Jörg Müller\n", "take", link), 2, "")
	if conns.Load() != 0 {
		t.Fatal("take reached the network with a locked vault")
	}
}

func TestCLILegacyEntryReadableAndDeletable(t *testing.T) {
	home := newVault(t)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	ref, err := vault.PrimaryRef()
	if err != nil {
		t.Fatal(err)
	}
	key, err := vault.LoadSessionFor(ref)
	if err != nil {
		t.Fatal(err)
	}
	err = vault.UpdateVault(ref, key, func(data *vault.VaultData) error {
		rev, err := vault.NewRevision("set", "prod:ctx:with:colons", "legacy-value")
		data.Append("my legacy name", rev)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	wantStdout(t, hort(t, home, "get", "my legacy name", "--env", "prod", "--context", "ctx:with:colons"), "legacy-value")
	if list := hortOK(t, home, "list", "--json"); !strings.Contains(list.stdout, `"my legacy name"`) || !strings.Contains(list.stdout, `"ctx:with:colons"`) {
		t.Fatalf("list: %+v", list)
	}
	if h := hortOK(t, home, "history", "my legacy name"); !strings.Contains(h.stdout, "legacy-value") {
		t.Fatalf("history: %+v", h)
	}
	wantError(t, hort(t, home, "set", "my legacy name", "--value", "new"), 1, "delete it and create it again under a valid name")
	hortOK(t, home, "delete", "my legacy name")
	wantError(t, hort(t, home, "get", "my legacy name", "--env", "prod", "--context", "ctx:with:colons"), 1, "not found")
}

func TestCLIMigrateFields(t *testing.T) {
	home := newVault(t)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	ref, err := vault.PrimaryRef()
	if err != nil {
		t.Fatal(err)
	}
	key, err := vault.LoadSessionFor(ref)
	if err != nil {
		t.Fatal(err)
	}
	err = vault.UpdateVault(ref, key, func(data *vault.VaultData) error {
		for _, r := range []struct{ name, field, key, val string }{
			{"svc", "", "*:*", "svc-secret-value"},
			{"coll", "", "*:*", "coll-legacy-value"},
			{"coll", "default", "*:*", "coll-explicit-value"},
		} {
			rev, err := vault.NewRevision("set", r.key, r.val)
			if err != nil {
				return err
			}
			rev.Field = r.field
			data.Append(r.name, rev)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	res := hortOK(t, home, "migrate-fields")
	if res.stdout != "" || !strings.Contains(res.stderr, "Migrated 1") || !strings.Contains(res.stderr, "coll (*:*)") {
		t.Fatalf("migrate-fields output: %+v", res)
	}
	for _, secret := range []string{"svc-secret-value", "coll-legacy-value", "coll-explicit-value"} {
		if strings.Contains(res.stdout+res.stderr, secret) {
			t.Fatalf("migrate-fields leaked secret %q: %+v", secret, res)
		}
	}
	wantStdout(t, hort(t, home, "get", "svc", "default"), "svc-secret-value")
	wantStdout(t, hort(t, home, "get", "svc"), "svc-secret-value")
	wantStdout(t, hort(t, home, "get", "coll", "default"), "coll-explicit-value")

	res2 := hortOK(t, home, "migrate-fields")
	if res2.stdout != "" || !strings.Contains(res2.stderr, "Migrated 0") {
		t.Fatalf("second migrate-fields output: %+v", res2)
	}
}

func TestCLIEnrollOffersTerminalAndShortIDGuidance(t *testing.T) {
	home := t.TempDir()
	wantError(t, hort(t, home, "enroll"), 1, "run `hort enroll` in a terminal")
	wantError(t, hort(t, home, "enroll", "ABCD1234"), 1, "full 26-character Account ID")
	wantError(t, hort(t, home, "enroll", "ABCD1234", "--browser"), 1, "without an account ID")
}
