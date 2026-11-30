package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/gefuege/hort/internal/helptext"
	"github.com/gefuege/hort/internal/store"
	"github.com/gefuege/hort/internal/vault"
)

// CmdMigrate converts the v3 vault into a new v4 account once (§9.1).
func CmdMigrate() error {
	ref, err := vault.PrimaryRef()
	if err != nil {
		return err
	}
	raw, err := vault.ReadV3(ref)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, helptext.ConvergeFirst)
	pass, err := ReadPassphrase("Enter passphrase: ")
	if err != nil {
		return err
	}
	created, err := vault.MigrateV3(ref, raw, pass, defaultDeviceName())
	if err != nil {
		return err
	}
	if err := vault.SaveSessionFor(ref, created.VK); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Vault migrated to v4 and unlocked. The v3 file stays in %s.\n", vault.PreV4BackupPath(ref))
	if dir, err := vault.HortDir(); err == nil {
		if _, err := os.Stat(filepath.Join(dir, "sources")); err == nil {
			fmt.Fprintf(os.Stderr, "%s is left untouched and no longer read.\n", filepath.Join(dir, "sources"))
		}
	}
	if err := confirmKit(created.Server, created.AccountID, created.SecretKey); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Run `hort sync` to register this vault on %s.\n", created.Server)
	return nil
}

// CmdMigrateFields moves legacy unnamed default field values into the explicit
// "default" field without overwriting existing "default" values.
func CmdMigrateFields() error {
	ref, key := requireKey()
	autoSync(ref, key)
	migrated, skipped, err := store.New(ref, key).MigrateDefaultFields()
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Migrated %d default field value(s).\n", migrated)
	if len(skipped) > 0 {
		fmt.Fprintf(os.Stderr, "Skipped %d collision(s) (field %q already exists):\n", len(skipped), store.DefaultField)
		for _, entry := range skipped {
			fmt.Fprintf(os.Stderr, "  %s\n", entry)
		}
	}
	autoSync(ref, key)
	return nil
}
