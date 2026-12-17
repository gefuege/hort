package cli

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/gefuege/hort/internal/pairing"
	"github.com/gefuege/hort/internal/store"
	"github.com/gefuege/hort/internal/vault"
	"golang.org/x/term"
)

// ExitLocked is the exit code when the vault is locked.
const ExitLocked = 2

// ReadPassphrase reads a passphrase from HORT_PASSPHRASE env var or terminal (no echo).
func ReadPassphrase(prompt string) ([]byte, error) {
	if env := os.Getenv("HORT_PASSPHRASE"); env != "" {
		return []byte(env), nil
	}

	fmt.Fprint(os.Stderr, prompt)
	pass, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, fmt.Errorf("reading passphrase: %w", err)
	}
	return pass, nil
}

// readSecretKey parses HORT_SECRET_KEY, or else ~/.hort/secret-key. A bad
// check symbol fails here, before any Argon2id work.
func readSecretKey(ref vault.VaultRef) ([]byte, error) {
	text := os.Getenv("HORT_SECRET_KEY")
	if text == "" {
		var err error
		if text, err = vault.ReadSecretKeyFile(ref); err != nil {
			if _, missing := os.Stat(ref.SecretKeyPath); os.IsNotExist(missing) {
				if _, paired, _ := vault.BrowserPairingName(ref); paired {
					return nil, errors.New("this browser-paired device does not store a Secret Key; use an unlocked browser or a device with the Secret Key for your Emergency Kit or a passphrase change, or set HORT_SECRET_KEY from your Emergency Kit")
				}
			}
			return nil, err
		}
	}
	return vault.ParseSecretKey(strings.TrimSpace(text))
}

// promptSecretKey reads the Secret Key for enroll from HORT_SECRET_KEY or the
// terminal (no echo). A bad check symbol fails before any Argon2id work.
func promptSecretKey() ([]byte, error) {
	if text := os.Getenv("HORT_SECRET_KEY"); text != "" {
		return vault.ParseSecretKey(strings.TrimSpace(text))
	}
	for {
		fmt.Fprint(os.Stderr, "Enter Secret Key: ")
		raw, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return nil, fmt.Errorf("reading Secret Key: %w", err)
		}
		key, err := vault.ParseSecretKey(strings.TrimSpace(string(raw)))
		if !errors.Is(err, vault.ErrSecretKeyMistyped) || !term.IsTerminal(int(os.Stdin.Fd())) {
			return key, err
		}
		fmt.Fprintln(os.Stderr, "Secret Key mistyped. Check it against your Emergency Kit and try again.")
	}
}

// readNewPassphrase asks twice unless HORT_PASSPHRASE answers both prompts.
func readNewPassphrase() ([]byte, error) {
	pass, err := ReadPassphrase("Enter new passphrase: ")
	if err != nil {
		return nil, err
	}
	confirm, err := ReadPassphrase("Confirm passphrase: ")
	if err != nil {
		return nil, err
	}
	if string(pass) != string(confirm) {
		return nil, fmt.Errorf("passphrases do not match")
	}
	return pass, nil
}

// defaultDeviceName is <os>-<4 random chars>; the hostname would leak (§5.2).
func defaultDeviceName() string {
	const alphabet = "0123456789abcdefghjkmnpqrstvwxyz"
	b := make([]byte, 4)
	_, _ = rand.Read(b) // crypto/rand.Read never fails
	for i := range b {
		b[i] = alphabet[b[i]&31]
	}
	return runtime.GOOS + "-" + string(b)
}

// CmdInit creates a new v4 vault and registers the account when the server
// answers within syncLimit; otherwise the first `hort sync` registers it.
// invite is the invitation code a server with invitations needs.
func CmdInit(server, name, invite string) error {
	ref, err := vault.PrimaryRef()
	if err != nil {
		return err
	}
	exists, err := vault.RefExists(ref)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("a vault already exists at %s", ref.Path)
	}
	if server == "" {
		server = vault.DefaultServer
	}
	if name == "" {
		name = defaultDeviceName()
	}
	pass, err := readNewPassphrase()
	if err != nil {
		return err
	}
	created, err := vault.CreateVault(ref, server, name, pass)
	if err != nil {
		return err
	}
	if err := vault.SaveSessionFor(ref, created.VK); err != nil {
		return err
	}
	// A sync time left by a vault moved away would describe the wrong account.
	if err := os.Remove(lastSyncPath(ref)); err != nil && !os.IsNotExist(err) {
		return err
	}
	fmt.Fprintln(os.Stderr, "Vault created and unlocked.")
	if err := confirmKit(created.Server, created.AccountID, created.SecretKey); err != nil {
		return err
	}
	if _, err := limitSync(syncLimit, func() (SyncReport, error) { return syncVault(ref, created.VK, invite) }); err != nil {
		fmt.Fprintf(os.Stderr, "warning: not registered on %s yet (%v); `hort sync` registers it later\n", created.Server, err)
	}
	return nil
}

// CmdUnlock opens the local vault with browser approval or the passphrase and Secret Key.
func CmdUnlock(browser bool) error {
	ref, err := vault.PrimaryRef()
	if err != nil {
		return err
	}
	exists, err := vault.RefExists(ref)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("no vault found — run `hort init` first")
	}

	if vault.IsUnlockedFor(ref) {
		fmt.Fprintln(os.Stderr, "Vault is already unlocked.")
		return nil
	}
	info, err := vault.ReadInfo(ref)
	if err != nil {
		return err
	}
	// Explicit manual credentials keep recovery and offline scripts available.
	if browser || os.Getenv("HORT_SECRET_KEY") == "" {
		name, paired, err := vault.BrowserPairingName(ref)
		if err != nil {
			return err
		}
		if paired {
			if !browser && !term.IsTerminal(int(os.Stdin.Fd())) {
				return errors.New("this device unlocks through your browser; run `hort unlock` in a terminal or `hort unlock --browser`, or set HORT_SECRET_KEY and HORT_PASSPHRASE for offline unlock")
			}
			return unlockWithBrowser(ref, info, name)
		}
	}
	if browser {
		return errors.New("this vault was not browser-paired; run `hort unlock` with its passphrase and Secret Key")
	}
	secretKey, err := readSecretKey(ref)
	if err != nil {
		return err
	}
	pass, err := ReadPassphrase("Enter passphrase: ")
	if err != nil {
		return err
	}
	vk, err := vault.UnlockVault(ref, pass, secretKey)
	if err != nil {
		return err
	}
	if err := vault.SaveSessionFor(ref, vk); err != nil {
		return err
	}

	fmt.Fprintln(os.Stderr, "Vault unlocked.")
	return nil
}

// requestPairing is replaced only by tests that verify the CLI's trust boundary.
var requestPairing = pairing.Request

func unlockWithBrowser(ref vault.VaultRef, info vault.VaultInfo, name string) error {
	accountID, vk, err := requestPairing(info.Server, name, "unlock", vault.FormatAccountID(info.AccountID))
	if err != nil {
		return err
	}
	if !bytes.Equal(accountID, info.AccountID) {
		return errors.New("browser approval belongs to a different account")
	}
	// Opening authenticates both the body and its header with the returned key.
	data, acct, err := vault.OpenAccount(ref, vk)
	if err != nil {
		return fmt.Errorf("browser approval did not unlock this vault: %w", err)
	}
	if !bytes.Equal(acct.ID, accountID) || acct.Server != info.Server || data.Device.Name != name {
		return errors.New("the local vault changed during browser approval; run `hort unlock` again")
	}
	if err := vault.SaveSessionFor(ref, vk); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Vault unlocked.")
	return nil
}

// CmdLock locks the vault by clearing its session.
func CmdLock() error {
	ref, err := vault.PrimaryRef()
	if err != nil {
		return err
	}
	if err := vault.ClearSessionFor(ref); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Vault locked.")
	return nil
}

// CmdStatus reports the local vault without any network call. Apps that
// depend on Hort can use `hort status --json` as their single readiness check.
func CmdStatus(jsonOutput bool) error {
	ref, err := vault.PrimaryRef()
	if err != nil {
		return err
	}
	var st Status
	exists, err := vault.RefExists(ref)
	if err != nil {
		return err
	}
	if exists {
		info, err := vault.ReadInfo(ref)
		if err != nil {
			return err
		}
		st.AccountID, st.Server = vault.FormatAccountID(info.AccountID), info.Server
		st.Unlocked = vault.IsUnlockedFor(ref)
		st.LastSyncAt = readLastSync(ref)
	}
	if st.Unlocked {
		key, err := vault.LoadSessionFor(ref)
		var data *vault.VaultData
		if err == nil {
			data, _, err = vault.LoadVault(ref, key)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: session does not open the vault: %v\n", err)
		} else {
			count := 0
			for _, entry := range data.Entries() {
				if _, _, visible := entry.Current(); visible {
					count++
				}
			}
			st.Ready = true
			st.Registered, st.DeviceID, st.SecretCount = &data.Sync.Registered, data.Device.ID, &count
		}
	}
	fmt.Print(FormatStatus(st, jsonOutput))
	return nil
}

// requireKey returns ref and VK; a locked vault exits with 2.
func requireKey() (vault.VaultRef, []byte) {
	ref, err := vault.PrimaryRef()
	if err == nil {
		var key []byte
		if key, err = vault.LoadSessionFor(ref); err == nil {
			return ref, key
		}
	}
	fmt.Fprintln(os.Stderr, err)
	os.Exit(ExitLocked)
	return vault.VaultRef{}, nil
}

// readStore syncs within syncLimit, then loads the store for a read. If the
// vault is locked we exit with 2.
func readStore() *store.Store {
	ref, key := requireKey()
	autoSync(ref, key)
	return store.New(ref, key)
}

// CmdKit prints the Emergency Kit again; it needs an unlocked vault.
func CmdKit() error {
	ref, key := requireKey()
	if _, _, err := vault.LoadVault(ref, key); err != nil {
		return err
	}
	info, err := vault.ReadInfo(ref)
	if err != nil {
		return err
	}
	secretKey, err := readSecretKey(ref)
	if err != nil {
		return err
	}
	fmt.Fprint(os.Stderr, FormatKit(info.Server, info.AccountID, secretKey))
	return nil
}

// CmdPassphrase sets a new passphrase with the same Secret Key.
func CmdPassphrase() error {
	ref, key := requireKey()
	secretKey, err := readSecretKey(ref)
	if err != nil {
		return err
	}
	pass, err := readNewPassphrase()
	if err != nil {
		return err
	}
	// A sync first takes a passphrase set on another device, so the new slot
	// version is normally the server's plus one.
	autoSync(ref, key)
	if err := vault.ChangePassphrase(ref, key, pass, secretKey); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Passphrase changed.")
	// The new slot applies locally whatever the server says; a push that does
	// not arrive goes again at the next sync, which compares slot versions.
	data, acct, err := vault.OpenAccount(ref, key)
	if err != nil || !data.Sync.Registered {
		return err
	}
	switch err := pushSlot(acct); {
	case errors.Is(err, errSlotConflict):
		return errors.New(slotConflict)
	case err != nil:
		fmt.Fprintf(os.Stderr, "warning: the server has not taken the new passphrase yet (%v); the next sync sends it\n", err)
	}
	return nil
}

// slotConflict explains a passphrase changed here while another device set
// one at least as new on the server.
const slotConflict = "the account keeps the passphrase set on another device; this device unlocks with your new one for now. Run `hort passphrase` again here to make yours the account's passphrase"

// CmdGet retrieves one value.
func CmdGet(name, field, env, context string) error {
	val, err := readStore().GetSecret(name, field, env, context)
	if err != nil {
		return err
	}
	fmt.Print(val)
	return nil
}

// CmdSet stores one value.
func CmdSet(name, field, value, env, context, description string) error {
	ref, key := requireKey()
	if err := store.New(ref, key).SetSecret(name, field, value, env, context, description); err != nil {
		return err
	}
	announceStored(name, field, env, context)
	autoSync(ref, key)
	return nil
}

// CmdList lists all entries.
func CmdList(jsonOutput bool) error {
	entries, err := readStore().List()
	if err != nil {
		return err
	}
	fmt.Print(FormatList(entries, jsonOutput))
	return nil
}

// CmdDescribe shows entry details.
func CmdDescribe(name string, jsonOutput bool) error {
	entry, err := readStore().Describe(name)
	if err != nil {
		return err
	}
	fmt.Print(FormatDescribe(entry, jsonOutput))
	return nil
}

// CmdDelete removes one value, or the whole entry when no field, env or context is given.
func CmdDelete(name, field, env, context string) error {
	ref, key := requireKey()
	if err := store.New(ref, key).Delete(name, field, env, context); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Deleted.")
	autoSync(ref, key)
	return nil
}

// CmdHistory exposes values only through an explicitly requested history read.
func CmdHistory(name string, jsonOutput bool) error {
	history, err := readStore().History(name)
	if err != nil {
		return err
	}
	if jsonOutput {
		encoded, err := json.MarshalIndent(history, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(encoded))
		return nil
	}
	for _, r := range history.Revisions {
		at := "unknown"
		if r.RecordedAt != nil {
			at = r.RecordedAt.UTC().Format(time.RFC3339Nano)
		}
		fmt.Printf("%s %s %s field=%q env=%q context=%q value=%q\n", at, r.ID, r.Op, r.Field, r.Env, r.Context, r.Value)
	}
	return nil
}
