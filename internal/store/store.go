package store

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/gefuege/hort/internal/vault"
)

// DefaultField is the explicit field name used when no field is specified.
const DefaultField = "default"

func normalizeField(field string) string {
	if field == "" {
		return DefaultField
	}
	return field
}

// EntryInfo is the metadata of an entry (contract §4). Fields lists the named
// fields; new writes use DefaultField ("default"), while unmigrated legacy
// values may still appear in Variants with Field "".
type EntryInfo struct {
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Fields      []string      `json:"fields"`
	Variants    []VariantInfo `json:"variants"`
}
type VariantInfo struct {
	Field   string `json:"field"`
	Env     string `json:"env"`
	Context string `json:"context"`
}

// Store reads and writes the one local vault with VK from the session.
type Store struct {
	ref vault.VaultRef
	key []byte
}

func New(ref vault.VaultRef, key []byte) *Store { return &Store{ref: ref, key: key} }

func (s *Store) load() (*vault.VaultData, error) {
	data, _, err := vault.LoadVault(s.ref, s.key)
	return data, err
}

func (s *Store) GetSecret(name, field, env, context string) (string, error) {
	data, err := s.load()
	if err != nil {
		return "", err
	}
	_, entry, _ := data.Entry(name)
	norm := normalizeField(field)
	if v, ok := entry.Resolve(norm, env, context); ok {
		return v, nil
	}
	// Fall back to legacy unnamed field ("") for unmigrated entries.
	if field == "" {
		if v, ok := entry.Resolve("", env, context); ok {
			return v, nil
		}
	}
	return "", fmt.Errorf("%q not found (field=%q, env=%q, context=%q)", name, norm, env, context)
}

// validated checks the new revisions of one write. A failure points at
// deleting and re-creating the entry only when the entry already holds what
// breaks the rules: its name, or the key being written.
func validated(name string, entry vault.Entry, exists bool, revisions ...vault.Revision) error {
	for _, r := range revisions {
		err := vault.ValidateWrite(name, r)
		if err == nil {
			continue
		}
		if exists && (vault.ValidateName(name) != nil || (vault.ValidateKey(r.Key) != nil && holdsKey(entry, r.Key))) {
			err = vault.WithLegacyHint(err)
		}
		return err
	}
	return nil
}

func holdsKey(entry vault.Entry, key vault.LookupKey) bool {
	values, _, _ := entry.Current()
	for k := range values {
		if vault.FoldKey(k.Key) == vault.FoldKey(key) {
			return true
		}
	}
	return false
}

// newSet writes field, env and context in the spelling the entry already
// holds for them, so a write never adds a second spelling of a value.
func newSet(entry vault.Entry, field, value, env, context string) (vault.Revision, error) {
	k := entry.Spelling(vault.ValueKey{Field: field, Key: vault.MakeLookupKey(env, context)})
	revision, err := vault.NewRevision("set", k.Key, value)
	revision.Field = k.Field
	return revision, err
}

// describeIfChanged is the describe revision when description is given and
// differs from the entry's current one.
func describeIfChanged(entry vault.Entry, description string) ([]vault.Revision, error) {
	if _, current, _ := entry.Current(); description == "" || description == current {
		return nil, nil
	}
	desc, err := vault.NewRevision("describe", "", description)
	if err != nil {
		return nil, err
	}
	return []vault.Revision{desc}, nil
}

func (s *Store) SetSecret(name, field, value, env, context, description string) error {
	field = normalizeField(field)
	data, err := s.load()
	if err != nil {
		return err
	}
	name, entry, exists := data.Entry(name)
	revision, err := newSet(entry, field, value, env, context)
	if err != nil {
		return err
	}
	desc, err := describeIfChanged(entry, description)
	if err != nil {
		return err
	}
	revisions := append([]vault.Revision{revision}, desc...)
	if err := validated(name, entry, exists, revisions...); err != nil {
		return err
	}
	return vault.UpdateVault(s.ref, s.key, func(data *vault.VaultData) error {
		for _, r := range revisions {
			data.Append(name, r)
		}
		return nil
	})
}

// ErrNameTaken refuses SaveShared under a name that holds a secret, also when
// the two names differ only in case.
var ErrNameTaken = errors.New("a secret of that name exists")

// SaveShared writes every field as its default value (env *, context *) plus
// the description under a name that holds no secret, in one update: either
// everything is written or nothing.
func (s *Store) SaveShared(name, description string, fields []vault.SharedField) error {
	return vault.UpdateVault(s.ref, s.key, func(data *vault.VaultData) error {
		spelling, entry, exists := data.Entry(name)
		if _, _, visible := entry.Current(); visible {
			return fmt.Errorf("%w: %q", ErrNameTaken, spelling)
		}
		revisions := []vault.Revision{}
		for _, f := range fields {
			revision, err := newSet(entry, normalizeField(f.Field), f.Value, "", "")
			if err != nil {
				return err
			}
			revisions = append(revisions, revision)
		}
		desc, err := describeIfChanged(entry, description)
		if err != nil {
			return err
		}
		revisions = append(revisions, desc...)
		if err := validated(spelling, entry, exists, revisions...); err != nil {
			return err
		}
		for _, r := range revisions {
			data.Append(spelling, r)
		}
		return nil
	})
}
func (s *Store) List() ([]EntryInfo, error) {
	data, err := s.load()
	if err != nil {
		return nil, err
	}
	entries := []EntryInfo{}
	for name, entry := range data.Entries() {
		if _, _, visible := entry.Current(); visible {
			entries = append(entries, entryToInfo(name, entry))
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	return entries, nil
}
func (s *Store) Describe(name string) (EntryInfo, error) {
	data, err := s.load()
	if err != nil {
		return EntryInfo{}, err
	}
	name, entry, _ := data.Entry(name)
	if _, _, visible := entry.Current(); !visible {
		return EntryInfo{}, fmt.Errorf("entry %q not found", name)
	}
	return entryToInfo(name, entry), nil
}

// Delete removes one value (field, env, context), or the whole entry when
// none of the three is given. Legacy names and keys can always be deleted.
func (s *Store) Delete(name, field, env, context string) error {
	op, key := "delete", vault.MakeLookupKey(env, context)
	rawField := field
	if field == "" && env == "" && context == "" {
		op, key = "delete-entry", ""
	} else {
		field = normalizeField(field)
	}
	return vault.UpdateVault(s.ref, s.key, func(data *vault.VaultData) error {
		spelling, entry, ok := data.Entry(name)
		values, _, visible := entry.Current()
		if !ok || !visible {
			return fmt.Errorf("entry %q not found", name)
		}
		k := entry.Spelling(vault.ValueKey{Field: field, Key: key})
		if op == "delete" {
			if _, ok := values[k]; !ok {
				if rawField == "" {
					legacyKey := entry.Spelling(vault.ValueKey{Field: "", Key: key})
					if _, legacyOK := values[legacyKey]; legacyOK {
						k = legacyKey
						ok = true
					}
				}
				if !ok {
					return fmt.Errorf("entry %q has no value for field=%q, env=%q, context=%q", spelling, field, env, context)
				}
			}
		}
		revision, err := vault.NewRevision(op, k.Key, "")
		if err != nil {
			return err
		}
		revision.Field = k.Field
		if err := vault.ValidateWrite(spelling, revision); err != nil {
			return err
		}
		data.Append(spelling, revision)
		return nil
	})
}

// MigrateDefaultFields moves active values stored under the legacy unnamed
// field ("") to DefaultField ("default"). If a value whose field folds to
// "default" already exists on the same (name, key), that value is skipped and
// recorded as "name (key)" in skipped without overwriting.
func (s *Store) MigrateDefaultFields() (migrated int, skipped []string, err error) {
	err = vault.UpdateVault(s.ref, s.key, func(data *vault.VaultData) error {
		entries := data.Entries()
		names := make([]string, 0, len(entries))
		for name, entry := range entries {
			if _, _, visible := entry.Current(); visible {
				names = append(names, name)
			}
		}
		sort.Strings(names)

		for _, name := range names {
			entry := entries[name]
			values, _, _ := entry.Current()
			var legacy []vault.ValueKey
			for vk := range values {
				if vk.Field == "" {
					legacy = append(legacy, vk)
				}
			}
			sort.Slice(legacy, func(i, j int) bool {
				return legacy[i].Key < legacy[j].Key
			})
			for _, vk := range legacy {
				if hasDefaultField(values, vk.Key) {
					skipped = append(skipped, fmt.Sprintf("%s (%s)", name, vk.Key))
					continue
				}
				setKey := entry.Spelling(vault.ValueKey{Field: DefaultField, Key: vk.Key})
				setRev, err := vault.NewRevision("set", setKey.Key, values[vk])
				if err != nil {
					return err
				}
				setRev.Field = setKey.Field

				delRev, err := vault.NewRevision("delete", vk.Key, "")
				if err != nil {
					return err
				}
				delRev.Field = ""

				data.Append(name, setRev)
				data.Append(name, delRev)
				migrated++
			}
		}
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return migrated, skipped, nil
}

func hasDefaultField(values map[vault.ValueKey]string, key vault.LookupKey) bool {
	foldedKey := vault.FoldKey(key)
	for vk := range values {
		if vault.FoldKey(vk.Field) == DefaultField && vault.FoldKey(vk.Key) == foldedKey {
			return true
		}
	}
	return false
}

// HistoryRevision is a revision with its lookup key split into env and context.
type HistoryRevision struct {
	ID         string     `json:"id"`
	RecordedAt *time.Time `json:"recorded_at"`
	Op         string     `json:"op"`
	Field      string     `json:"field"`
	Env        string     `json:"env"`
	Context    string     `json:"context"`
	Value      string     `json:"value"`
}
type HistoryInfo struct {
	Name      string            `json:"name"`
	Revisions []HistoryRevision `json:"revisions"`
}

// History includes deleted entries; it is the explicit value read.
func (s *Store) History(name string) (HistoryInfo, error) {
	data, err := s.load()
	if err != nil {
		return HistoryInfo{}, err
	}
	name, entry, ok := data.Entry(name)
	if !ok {
		return HistoryInfo{}, fmt.Errorf("entry %q not found", name)
	}
	revisions := []HistoryRevision{}
	for _, r := range entry.History() {
		h := HistoryRevision{ID: r.ID, RecordedAt: r.RecordedAt, Op: r.Op, Field: r.Field, Value: r.Value}
		if r.Key != "" {
			h.Env, h.Context = vault.ParseLookupKey(r.Key)
		}
		revisions = append(revisions, h)
	}
	return HistoryInfo{Name: name, Revisions: revisions}, nil
}

func entryToInfo(name string, entry vault.Entry) EntryInfo {
	values, description, _ := entry.Current()
	fields := map[string]bool{}
	variants := make([]VariantInfo, 0, len(values))
	for vk := range values {
		env, ctx := vault.ParseLookupKey(vk.Key)
		if vk.Field != "" {
			fields[vk.Field] = true
		}
		variants = append(variants, VariantInfo{Field: vk.Field, Env: env, Context: ctx})
	}
	sort.Slice(variants, func(i, j int) bool {
		a, b := variants[i], variants[j]
		if a.Field != b.Field {
			return a.Field < b.Field
		}
		if a.Env != b.Env {
			return a.Env < b.Env
		}
		return a.Context < b.Context
	})
	return EntryInfo{Name: name, Description: description, Fields: sortedSetKeys(fields), Variants: variants}
}
func sortedSetKeys(m map[string]bool) []string {
	keys := []string{}
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
