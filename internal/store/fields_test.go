package store

import (
	"strings"
	"testing"

	"github.com/gefuege/hort/internal/vault"
)

func TestFieldsResolveWithoutFallbackToDefaultField(t *testing.T) {
	primarySetup(t)
	s, err := NewFromSession()
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []struct{ field, value, env string }{
		{"", "default-value", ""}, {"password", "pw-base", ""}, {"password", "pw-prod", "prod"}, {"username", "user", "prod"},
	} {
		if err := s.SetSecret("db", w.field, w.value, w.env, "", "database"); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range []struct{ field, env, want string }{
		{"", "", "default-value"}, {"", "prod", "default-value"},
		{"password", "", "pw-base"}, {"password", "prod", "pw-prod"}, {"password", "staging", "pw-base"},
		{"username", "prod", "user"},
	} {
		if v, err := s.GetSecret("db", r.field, r.env, ""); err != nil || v != r.want {
			t.Errorf("field=%q env=%q: %q, %v; want %q", r.field, r.env, v, err, r.want)
		}
	}
	// username has only a prod value: no fallback to its absent baseline, no
	// fallback to the default field, no value for a field that does not exist.
	for _, r := range []struct{ field, env string }{{"username", ""}, {"username", "staging"}, {"token", "prod"}} {
		if v, err := s.GetSecret("db", r.field, r.env, ""); err == nil {
			t.Errorf("field=%q env=%q resolved to %q", r.field, r.env, v)
		}
	}

	entries, err := s.List()
	if err != nil || len(entries) != 1 {
		t.Fatalf("list: %v %v", entries, err)
	}
	e := entries[0]
	if strings.Join(e.Fields, ",") != "default,password,username" || len(e.Variants) != 4 {
		t.Fatalf("entry info: %+v", e)
	}
	want := []VariantInfo{{"default", "*", "*"}, {"password", "*", "*"}, {"password", "prod", "*"}, {"username", "prod", "*"}}
	for i, v := range e.Variants {
		if v != want[i] {
			t.Errorf("variant %d: %+v, want %+v", i, v, want[i])
		}
	}
}

func TestDeleteFieldAndEntry(t *testing.T) {
	primarySetup(t)
	s, err := NewFromSession()
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"", "a", "b"} {
		if err := s.SetSecret("e", field, "v-"+field, "", "", ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Delete("e", "a", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSecret("e", "a", "", ""); err == nil {
		t.Fatal("deleted field still resolves")
	}
	if v, err := s.GetSecret("e", "b", "", ""); err != nil || v != "v-b" {
		t.Fatalf("other field affected: %q %v", v, err)
	}
	if err := s.Delete("e", "a", "", ""); err == nil {
		t.Fatal("deleting a missing value succeeded")
	}
	if err := s.Delete("e", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Describe("e"); err == nil {
		t.Fatal("entry survived delete-entry")
	}
}

func TestHistoryJSONShape(t *testing.T) {
	primarySetup(t)
	s, err := NewFromSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetSecret("e", "pw", "v", "prod", "heine", "d"); err != nil {
		t.Fatal(err)
	}
	h, err := s.History("e")
	if err != nil || h.Name != "e" || len(h.Revisions) != 2 {
		t.Fatalf("history: %+v %v", h, err)
	}
	set, describe := h.Revisions[0], h.Revisions[1]
	if set.Op != "set" || set.Field != "pw" || set.Env != "prod" || set.Context != "heine" || set.Value != "v" {
		t.Errorf("set revision: %+v", set)
	}
	if describe.Op != "describe" || describe.Env != "" || describe.Context != "" || describe.Value != "d" {
		t.Errorf("describe revision: %+v", describe)
	}
}

// legacyVault holds what a v3 vault may hold and the new write rules refuse.
func legacyVault(t *testing.T) *Store {
	t.Helper()
	primarySetup(t)
	s, err := NewFromSession()
	if err != nil {
		t.Fatal(err)
	}
	err = vault.UpdateVault(s.ref, s.key, func(data *vault.VaultData) error {
		for _, r := range []vault.Revision{
			{Op: "set", Key: "prod:ctx:with:colons", Value: "legacy-value"},
			{Op: "describe", Value: "old entry"},
		} {
			rev, err := vault.NewRevision(r.Op, r.Key, r.Value)
			if err != nil {
				return err
			}
			data.Append("my legacy name", rev)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestLegacyEntryStaysReadableAndDeletable(t *testing.T) {
	s := legacyVault(t)
	// The key splits at the first colon: env "prod", context "ctx:with:colons".
	if v, err := s.GetSecret("my legacy name", "", "prod", "ctx:with:colons"); err != nil || v != "legacy-value" {
		t.Fatalf("get: %q %v", v, err)
	}
	entries, err := s.List()
	if err != nil || len(entries) != 1 || entries[0].Name != "my legacy name" || entries[0].Variants[0].Context != "ctx:with:colons" {
		t.Fatalf("list: %+v %v", entries, err)
	}
	if h, err := s.History("my legacy name"); err != nil || len(h.Revisions) != 2 || h.Revisions[0].Context != "ctx:with:colons" {
		t.Fatalf("history: %+v %v", h, err)
	}
	if err := s.Delete("my legacy name", "", "prod", "ctx:with:colons"); err != nil {
		t.Fatalf("delete of the legacy value: %v", err)
	}
	if err := s.Delete("my legacy name", "", "", ""); err != nil {
		t.Fatalf("delete-entry of the legacy name: %v", err)
	}
}

func TestSetOnLegacyEntryPointsAtRecreating(t *testing.T) {
	s := legacyVault(t)
	for _, env := range []string{"", "prod"} {
		err := s.SetSecret("my legacy name", "", "new", env, "", "")
		if err == nil || !strings.Contains(err.Error(), "delete it and create it again under a valid name") {
			t.Fatalf("env=%q: %v", env, err)
		}
	}
	// A new name that breaks the rules gets the plain error without the hint.
	err := s.SetSecret("bad name", "", "v", "", "", "")
	if err == nil || strings.Contains(err.Error(), "predates") {
		t.Fatalf("new invalid name: %v", err)
	}
	if v, err := s.GetSecret("my legacy name", "", "prod", "ctx:with:colons"); err != nil || v != "legacy-value" {
		t.Fatalf("refused write changed the entry: %q %v", v, err)
	}
}

func TestSetRefusesInvalidWritesWithoutChanges(t *testing.T) {
	primarySetup(t)
	s, err := NewFromSession()
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []struct{ name, field, env, ctx string }{
		{"-lead", "", "", ""}, {"a b", "", "", ""}, {"ok", "Bad", "", ""}, {"ok", "", "a:b", ""}, {"ok", "", "", "x y"}, {"ok", "", "pr*", ""},
	} {
		if err := s.SetSecret(w.name, w.field, "v", w.env, w.ctx, "d"); err == nil {
			t.Errorf("accepted %+v", w)
		}
	}
	if entries, _ := s.List(); len(entries) != 0 {
		t.Fatalf("refused writes left entries: %+v", entries)
	}
}

func TestDefaultFieldNormalizationOnReadsWritesAndDeletes(t *testing.T) {
	primarySetup(t)
	s, err := NewFromSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetSecret("svc", "", "base-val", "", "", "service"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSecret("svc", "", "prod-val", "prod", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSecret("svc", "token", "tok-val", "", "", ""); err != nil {
		t.Fatal(err)
	}

	info, err := s.Describe("svc")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(info.Fields, ",") != "default,token" {
		t.Fatalf("fields = %v, want [default token]", info.Fields)
	}
	for _, q := range []struct{ field, env, want string }{
		{"", "", "base-val"},
		{"default", "", "base-val"},
		{"DEFAULT", "", "base-val"},
		{"", "prod", "prod-val"},
		{"default", "prod", "prod-val"},
	} {
		if got, err := s.GetSecret("svc", q.field, q.env, ""); err != nil || got != q.want {
			t.Fatalf("GetSecret(%q, %q) = %q, %v; want %q", q.field, q.env, got, err, q.want)
		}
	}

	// Deleting with field="" and env="prod" deletes only ("default", "prod:*").
	if err := s.Delete("svc", "", "prod", ""); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetSecret("svc", "default", "prod", ""); err != nil || got != "base-val" {
		t.Fatalf("after scoped delete: got %q, %v; want fallback base-val", got, err)
	}
	// Deleting explicit "default" without scope deletes ("default", "*:*"), leaving "token".
	if err := s.Delete("svc", DefaultField, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSecret("svc", "", "", ""); err == nil {
		t.Fatal("default field survived explicit delete")
	}
	if got, err := s.GetSecret("svc", "token", "", ""); err != nil || got != "tok-val" {
		t.Fatalf("other field affected: %q %v", got, err)
	}
	// Deleting with all three empty still removes the whole entry.
	if err := s.Delete("svc", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Describe("svc"); err == nil {
		t.Fatal("entry survived delete-entry")
	}
}

func appendRawRevision(t *testing.T, s *Store, name, op, field, key, value string) {
	t.Helper()
	err := vault.UpdateVault(s.ref, s.key, func(data *vault.VaultData) error {
		rev, err := vault.NewRevision(op, key, value)
		if err != nil {
			return err
		}
		rev.Field = field
		data.Append(name, rev)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestMigrateDefaultFieldsMigratesAndIsIdempotent(t *testing.T) {
	primarySetup(t)
	s, err := NewFromSession()
	if err != nil {
		t.Fatal(err)
	}
	// Entry "a": two active legacy "" values + one named field.
	appendRawRevision(t, s, "a", "set", "", "*:*", "val-base")
	appendRawRevision(t, s, "a", "set", "", "prod:heine", "val-prod")
	appendRawRevision(t, s, "a", "set", "token", "*:*", "val-tok")
	// Entry "b": legacy "" value that was deleted, plus an active named field.
	appendRawRevision(t, s, "b", "set", "", "*:*", "gone")
	appendRawRevision(t, s, "b", "delete", "", "*:*", "")
	appendRawRevision(t, s, "b", "set", "api-key", "*:*", "k")
	// Entry "c": deleted whole entry (not visible).
	appendRawRevision(t, s, "c", "set", "", "*:*", "deleted-entry-val")
	appendRawRevision(t, s, "c", "delete-entry", "", "", "")
	// Entry "d": already uses "default".
	if err := s.SetSecret("d", DefaultField, "already-default", "", "", ""); err != nil {
		t.Fatal(err)
	}

	migrated, skipped, err := s.MigrateDefaultFields()
	if err != nil {
		t.Fatalf("MigrateDefaultFields: %v", err)
	}
	if migrated != 2 || len(skipped) != 0 {
		t.Fatalf("migrated=%d skipped=%v; want 2, []", migrated, skipped)
	}

	info, err := s.Describe("a")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(info.Fields, ",") != "default,token" {
		t.Fatalf("a fields = %v, want [default token]", info.Fields)
	}
	for _, v := range info.Variants {
		if v.Field == "" {
			t.Fatalf("a still has empty field variant: %+v", v)
		}
	}
	if got, err := s.GetSecret("a", DefaultField, "", ""); err != nil || got != "val-base" {
		t.Fatalf("a default base = %q, %v", got, err)
	}
	if got, err := s.GetSecret("a", DefaultField, "prod", "heine"); err != nil || got != "val-prod" {
		t.Fatalf("a default prod:heine = %q, %v", got, err)
	}
	if got, err := s.GetSecret("a", "token", "", ""); err != nil || got != "val-tok" {
		t.Fatalf("a token = %q, %v", got, err)
	}
	if _, err := s.Describe("c"); err == nil {
		t.Fatal("deleted entry c was revived")
	}
	bInfo, err := s.Describe("b")
	if err != nil || strings.Join(bInfo.Fields, ",") != "api-key" {
		t.Fatalf("b info = %+v, %v", bInfo, err)
	}

	// Second run is idempotent.
	migrated2, skipped2, err := s.MigrateDefaultFields()
	if err != nil {
		t.Fatalf("second MigrateDefaultFields: %v", err)
	}
	if migrated2 != 0 || len(skipped2) != 0 {
		t.Fatalf("second run: migrated=%d skipped=%v; want 0, []", migrated2, skipped2)
	}
}

func TestMigrateDefaultFieldsSkipsCollisionWithoutOverwriting(t *testing.T) {
	primarySetup(t)
	s, err := NewFromSession()
	if err != nil {
		t.Fatal(err)
	}
	// Collision on (*:*): legacy "" and "default" both exist.
	appendRawRevision(t, s, "db", "set", "", "*:*", "legacy-base")
	appendRawRevision(t, s, "db", "set", "default", "*:*", "explicit-base")
	// Non-colliding legacy value on prod:* in the same entry.
	appendRawRevision(t, s, "db", "set", "", "prod:*", "legacy-prod")

	migrated, skipped, err := s.MigrateDefaultFields()
	if err != nil {
		t.Fatalf("MigrateDefaultFields: %v", err)
	}
	if migrated != 1 {
		t.Fatalf("migrated = %d, want 1", migrated)
	}
	if len(skipped) != 1 || skipped[0] != "db (*:*)" {
		t.Fatalf("skipped = %v, want [db (*:*)]", skipped)
	}

	// Explicit "default" at *:* must not be overwritten.
	if got, err := s.GetSecret("db", DefaultField, "", ""); err != nil || got != "explicit-base" {
		t.Fatalf("explicit default overwritten: got %q, %v", got, err)
	}
	// Legacy "" at *:* must remain in Current() untouched.
	data, err := s.load()
	if err != nil {
		t.Fatal(err)
	}
	_, entry, _ := data.Entry("db")
	values, _, _ := entry.Current()
	if got := values[vault.ValueKey{Field: "", Key: "*:*"}]; got != "legacy-base" {
		t.Fatalf("legacy value at *:* = %q, want legacy-base", got)
	}
	// Non-colliding prod:* was migrated.
	if got, err := s.GetSecret("db", DefaultField, "prod", ""); err != nil || got != "legacy-prod" {
		t.Fatalf("migrated prod:* = %q, %v", got, err)
	}
	if _, ok := values[vault.ValueKey{Field: "", Key: "prod:*"}]; ok {
		t.Fatal("legacy prod:* was not deleted after migration")
	}

	// Idempotent on repeat: 0 migrated, same collision reported.
	migrated2, skipped2, err := s.MigrateDefaultFields()
	if err != nil || migrated2 != 0 || len(skipped2) != 1 || skipped2[0] != "db (*:*)" {
		t.Fatalf("repeat run: migrated=%d skipped=%v err=%v", migrated2, skipped2, err)
	}
}
