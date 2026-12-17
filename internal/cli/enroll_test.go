package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gefuege/hort/internal/api"
	"github.com/gefuege/hort/internal/vault"
)

func TestEnrollmentChoices(t *testing.T) {
	id := vault.FormatAccountID(bytes.Repeat([]byte{1}, vault.AccountIDSize))
	for _, tc := range []struct {
		name, input, flagName, wantName, wantID string
		browser                                 bool
	}{
		{"browser default", "\n\n", "", enrollmentDeviceName(), "", true},
		{"chosen name", "my laptop\nbrowser\n", "", "my laptop", "", true},
		{"manual retries short ID", "manual\nABCD1234\n" + id + "\n", "server", "server", id, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			gotID, name, browser, err := promptEnrollment(strings.NewReader(tc.input), &out, tc.flagName)
			if err != nil || gotID != tc.wantID || name != tc.wantName || browser != tc.browser {
				t.Fatalf("choice: %q, %q, %v, %v", gotID, name, browser, err)
			}
			if strings.Contains(tc.name, "short ID") && !strings.Contains(out.String(), "too short") {
				t.Fatal("short ID did not explain where to find the full Account ID")
			}
		})
	}
}

func pairingForTest(t *testing.T, run func(server, name, action, account string) ([]byte, []byte, error)) {
	t.Helper()
	before := requestPairing
	requestPairing = run
	t.Cleanup(func() { requestPairing = before })
}

// The TLS server supplies the ordinary signed slot, enrollment and encrypted
// revision paths; only the browser handoff is stubbed at its CLI boundary.
func browserAccount(t *testing.T) (vault.NewVault, vault.Account, *httptest.Server, *int, *vault.Slot) {
	t.Helper()
	var account vault.Account
	var slot vault.Slot
	enrolls := new(int)
	var deviceID string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/slot"):
			_ = json.NewEncoder(w).Encode(map[string]any{"ak_pub": publicKey(account.Keys.AK), "slot": api.Slot{ID: vault.PassphraseSlotID, Version: slot.Version, Bytes: slot.Bytes, AKSig: slot.AKSig}})
		case r.Method == "POST" && r.URL.Path == "/api/v1/devices":
			*enrolls++
			var d struct {
				ID string `json:"device_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&d)
			deviceID = d.ID
			_, _ = io.WriteString(w, "{}")
		case r.Method == "GET" && r.URL.Path == "/api/v1/revisions":
			ct, err := vault.SealRevision(account.Keys.RK, account.ID, "token", vault.Revision{ID: strings.Repeat("a", 32), Op: "set", Key: "*:*", Value: "synthetic-token"})
			if err != nil {
				t.Error(err)
				w.WriteHeader(500)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"revisions": []api.Envelope{{ID: strings.Repeat("a", 32), CT: ct}}, "cursor": 1, "more": false})
		case r.Method == "GET" && r.URL.Path == "/api/v1/devices":
			_ = json.NewEncoder(w).Encode(api.Devices{Devices: []api.DeviceInfo{{ID: deviceID, Name: "paired laptop"}}, DevicesVersion: 1})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	before := api.HTTPClient
	api.HTTPClient = srv.Client()
	t.Cleanup(func() { api.HTTPClient = before })
	use(t, t.TempDir())
	nv, err := vault.CreateVault(primary(t), srv.URL, "original", []byte("synthetic-passphrase"))
	must(t, err)
	_, account, err = vault.OpenAccount(primary(t), nv.VK)
	must(t, err)
	slot = account.Slot
	use(t, t.TempDir())
	t.Setenv("HORT_SECRET_KEY", "")
	return nv, account, srv, enrolls, &slot
}

func TestBrowserEnrollLockAndUnlock(t *testing.T) {
	nv, account, srv, enrolls, _ := browserAccount(t)
	calls := 0
	pairingForTest(t, func(server, name, action, id string) ([]byte, []byte, error) {
		calls++
		if server != srv.URL || name != "paired laptop" || (calls == 1 && (action != "enroll" || id != "")) || (calls == 2 && (action != "unlock" || id != vault.FormatAccountID(account.ID))) {
			t.Fatalf("unexpected pairing request: %q, %q, %q, %q", server, name, action, id)
		}
		return account.ID, nv.VK, nil
	})
	must(t, CmdEnroll("", srv.URL, "paired laptop", true))
	ref := primary(t)
	if *enrolls != 1 {
		t.Fatalf("enrolled %d times", *enrolls)
	}
	if _, err := os.Stat(ref.SecretKeyPath); !os.IsNotExist(err) {
		t.Fatalf("browser enrollment wrote a Secret Key: %v", err)
	}
	name, paired, err := vault.BrowserPairingName(ref)
	if err != nil || !paired || name != "paired laptop" {
		t.Fatalf("pairing record: %q, %v, %v", name, paired, err)
	}
	data, _, err := vault.OpenAccount(ref, nv.VK)
	must(t, err)
	if !data.Sync.Registered || data.Sync.Cursor != 1 || data.Secrets["token"].Revisions[0].Value != "synthetic-token" {
		t.Fatalf("pulled body: %+v", data.Sync)
	}
	must(t, CmdLock())
	must(t, CmdUnlock(true))
	key, err := vault.LoadSessionFor(ref)
	if err != nil || !bytes.Equal(key, nv.VK) {
		t.Fatalf("session: %v", err)
	}
	if calls != 2 {
		t.Fatalf("pairing calls: %d", calls)
	}
	if err := CmdKit(); err == nil || !strings.Contains(err.Error(), "does not store a Secret Key") {
		t.Fatalf("kit: %v", err)
	}
	if err := CmdPassphrase(); err == nil || !strings.Contains(err.Error(), "passphrase change") {
		t.Fatalf("passphrase: %v", err)
	}
	// Emergency Kit recovery stays entirely offline, including for paired vaults.
	must(t, CmdLock())
	t.Setenv("HORT_SECRET_KEY", vault.FormatSecretKey(nv.SecretKey))
	t.Setenv("HORT_PASSPHRASE", "synthetic-passphrase")
	must(t, CmdUnlock(false))
	if calls != 2 {
		t.Fatal("manual offline unlock requested browser approval")
	}
}

func TestBrowserEnrollmentRejectsUntrustedVaultKeyAndSlot(t *testing.T) {
	for _, bad := range []string{"foreign key", "forged slot", "foreign account key"} {
		t.Run(bad, func(t *testing.T) {
			nv, account, srv, enrolls, slot := browserAccount(t)
			vk := nv.VK
			switch bad {
			case "foreign key":
				vk = bytes.Repeat([]byte{0x42}, vault.KeySize)
			case "forged slot":
				slot.AKSig = make([]byte, ed25519.SignatureSize)
			case "foreign account key":
				// A different Account ID changes the derived AK even with the same VK.
				account.ID = bytes.Repeat([]byte{0x43}, vault.AccountIDSize)
			}
			pairingForTest(t, func(string, string, string, string) ([]byte, []byte, error) { return account.ID, vk, nil })
			if err := CmdEnroll("", srv.URL, "paired laptop", true); err == nil {
				t.Fatal("accepted untrusted browser/server response")
			}
			if *enrolls != 0 {
				t.Fatal("registered a device before authenticating the vault key and signed slot")
			}
			ref := primary(t)
			if exists, err := vault.RefExists(ref); err != nil || exists {
				t.Fatalf("created local vault: %v", err)
			}
			if _, err := os.Stat(ref.SecretKeyPath); !os.IsNotExist(err) {
				t.Fatalf("created Secret Key: %v", err)
			}
		})
	}
}

func TestBrowserUnlockRefusesDifferentAccountOrKey(t *testing.T) {
	nv, account, srv, _, _ := browserAccount(t)
	pairingForTest(t, func(string, string, string, string) ([]byte, []byte, error) { return account.ID, nv.VK, nil })
	must(t, CmdEnroll("", srv.URL, "paired laptop", true))
	must(t, CmdLock())
	for _, bad := range []string{"account", "key"} {
		t.Run(bad, func(t *testing.T) {
			id, vk := account.ID, nv.VK
			if bad == "account" {
				id = bytes.Repeat([]byte{0x42}, vault.AccountIDSize)
			} else {
				vk = bytes.Repeat([]byte{0x42}, vault.KeySize)
			}
			pairingForTest(t, func(string, string, string, string) ([]byte, []byte, error) { return id, vk, nil })
			if err := CmdUnlock(true); err == nil {
				t.Fatal("accepted wrong approval")
			}
			if vault.IsUnlockedFor(primary(t)) {
				t.Fatal("saved an unverified session")
			}
		})
	}
}

func TestManualUnlockMissingSecretKeyDoesNotStartBrowser(t *testing.T) {
	use(t, t.TempDir())
	ref := primary(t)
	_, err := vault.CreateVault(ref, vault.DefaultServer, "manual", []byte("synthetic-passphrase"))
	must(t, err)
	must(t, os.Remove(ref.SecretKeyPath))
	t.Setenv("HORT_SECRET_KEY", "")
	pairingForTest(t, func(string, string, string, string) ([]byte, []byte, error) {
		t.Fatal("missing Secret Key launched browser")
		return nil, nil, nil
	})
	if err := CmdUnlock(false); err == nil || !strings.Contains(err.Error(), "no Secret Key at") {
		t.Fatalf("missing Secret Key: %v", err)
	}
}

func TestBrowserRoutingRequiresMatchingMarkerAndExplicitRedirectedIntent(t *testing.T) {
	nv, account, srv, _, _ := browserAccount(t)
	pairingForTest(t, func(string, string, string, string) ([]byte, []byte, error) { return account.ID, nv.VK, nil })
	must(t, CmdEnroll("", srv.URL, "paired laptop", true))
	must(t, CmdLock())
	pairingForTest(t, func(string, string, string, string) ([]byte, []byte, error) {
		t.Fatal("unexpected browser launch")
		return nil, nil, nil
	})
	// The test runner has redirected input, as do unattended CLI consumers.
	if err := CmdUnlock(false); err == nil || !strings.Contains(err.Error(), "--browser") {
		t.Fatalf("redirected input: %v", err)
	}
	ref := primary(t)
	raw, err := os.ReadFile(ref.Path)
	must(t, err)
	// A changed plaintext server URL remains syntactically valid, but no longer
	// agrees with the pairing record. Do not send the user to that server.
	tampered := bytes.Replace(raw, []byte(srv.URL), []byte(strings.Replace(srv.URL, "127.0.0.1", "127.0.0.2", 1)), 1)
	must(t, os.WriteFile(ref.Path, tampered, 0600))
	if err := CmdUnlock(true); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatched server: %v", err)
	}
	if vault.IsUnlockedFor(ref) {
		t.Fatal("mismatched marker saved a session")
	}
}

func TestEnrollmentRedirectedInputAndShortAccountID(t *testing.T) {
	use(t, t.TempDir())
	pairingForTest(t, func(string, string, string, string) ([]byte, []byte, error) {
		t.Fatal("unexpected browser launch")
		return nil, nil, nil
	})
	if err := CmdEnroll("", "", "", false); err == nil || !strings.Contains(err.Error(), "terminal") {
		t.Fatalf("redirected input: %v", err)
	}
	if err := CmdEnroll("ABCD1234", "", "", false); err == nil || !strings.Contains(err.Error(), "too short") {
		t.Fatalf("short ID: %v", err)
	}
}

func TestManualEnrollmentKeepsSecretKeyAndOfflineUnlock(t *testing.T) {
	nv, account, srv, enrolls, _ := browserAccount(t)
	t.Setenv("HORT_SECRET_KEY", vault.FormatSecretKey(nv.SecretKey))
	t.Setenv("HORT_PASSPHRASE", "synthetic-passphrase")
	pairingForTest(t, func(string, string, string, string) ([]byte, []byte, error) {
		t.Fatal("manual enrollment started browser approval")
		return nil, nil, nil
	})
	must(t, CmdEnroll(vault.FormatAccountID(account.ID), srv.URL, "manual laptop", false))
	if *enrolls != 1 {
		t.Fatalf("manual enrollment calls: %d", *enrolls)
	}
	ref := primary(t)
	stored, err := vault.ReadSecretKeyFile(ref)
	if err != nil || strings.TrimSpace(stored) != vault.FormatSecretKey(nv.SecretKey) {
		t.Fatalf("stored Secret Key: %v", err)
	}
	if _, paired, err := vault.BrowserPairingName(ref); err != nil || paired {
		t.Fatalf("manual device marked browser-paired: %v", err)
	}
	must(t, CmdLock())
	t.Setenv("HORT_SECRET_KEY", "")
	must(t, CmdUnlock(false))
	if !vault.IsUnlockedFor(ref) {
		t.Fatal("manual unlock did not save its session")
	}
}
