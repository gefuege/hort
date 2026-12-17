// Package pairing receives a vault key from an unlocked Hort browser.
package pairing

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gefuege/hort/internal/api"
)

var encoding = base64.RawURLEncoding.Strict()

type request struct {
	private *ecdh.PrivateKey
	hash    [32]byte
	token   string
}

// Only the digest reaches the relay. The fragment binds the recipient key,
// purpose and displayed device together without exposing them to the relay.
func newRequest(name, action, account string) (*request, error) {
	if len(name) == 0 || len(name) > 64 || !utf8.ValidString(name) || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return nil, errors.New("use a device name of 1–64 bytes without control characters")
	}
	private, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	meta, err := json.Marshal(map[string]string{"name": name, "action": action, "account": account})
	if err != nil {
		return nil, err
	}
	raw := append(private.PublicKey().Bytes(), meta...)
	return &request{private, sha256.Sum256(raw), encoding.EncodeToString(raw)}, nil
}

func (r *request) open(box string) ([]byte, []byte, error) {
	bad := errors.New("invalid pairing response — restart pairing in this terminal")
	b, err := encoding.DecodeString(box)
	if err != nil || len(b) != 141 {
		return nil, nil, bad
	}
	pub, err := ecdh.P256().NewPublicKey(b[:65])
	if err != nil {
		return nil, nil, bad
	}
	shared, err := r.private.ECDH(pub)
	if err != nil {
		return nil, nil, bad
	}
	defer clear(shared)
	key, err := hkdf.Key(sha256.New, shared, r.hash[:], "hort/pair/v1", 32)
	if err != nil {
		return nil, nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	plain, err := aead.Open(nil, b[65:77], b[77:], r.hash[:])
	if err != nil {
		return nil, nil, bad
	}
	return plain[:16:16], plain[16:], nil
}

func post(ctx context.Context, endpoint, id string) (string, error) {
	body, _ := json.Marshal(map[string]string{"id": id})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := api.HTTPClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("contacting pairing server: %w", err)
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusCreated, http.StatusNoContent:
		return "", nil
	case http.StatusGone:
		return "", errors.New("pairing expired — start again in this terminal")
	case http.StatusOK:
		var reply struct{ Box string }
		raw, err := io.ReadAll(io.LimitReader(res.Body, 1025))
		if err != nil || len(raw) > 1024 || json.Unmarshal(raw, &reply) != nil || reply.Box == "" {
			return "", errors.New("invalid pairing response")
		}
		return reply.Box, nil
	default:
		return "", fmt.Errorf("pairing server returned HTTP %d — restart pairing or use your Emergency Kit for manual enrollment", res.StatusCode)
	}
}

func openBrowser(link string) {
	var cmd *exec.Cmd
	switch {
	case runtime.GOOS == "darwin":
		cmd = exec.Command("open", link)
	case runtime.GOOS == "linux" && os.Getenv("WSL_DISTRO_NAME") != "":
		// WSL can disable Windows PATH import while keeping interop enabled.
		cmd = exec.Command("/mnt/c/Windows/System32/rundll32.exe", "url.dll,FileProtocolHandler", link)
	case runtime.GOOS == "windows":
		cmd = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", link)
	default:
		cmd = exec.Command("xdg-open", link)
	}
	if cmd.Start() == nil {
		go func() { _ = cmd.Wait() }()
	}
}

// Request starts one short-lived exchange. The printed link also works on
// another device when the terminal has no desktop or browser.
func Request(server, name, action, account string) ([]byte, []byte, error) {
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, nil, errors.New("browser pairing requires an HTTPS server origin")
	}
	r, err := newRequest(name, action, account)
	if err != nil {
		return nil, nil, err
	}
	origin := "https://" + u.Host
	endpoint := origin + "/api/v1/pair/"
	id := encoding.EncodeToString(r.hash[:])
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if _, err := post(ctx, endpoint+"start", id); err != nil {
		return nil, nil, err
	}
	link := origin + "/devices#pair=" + r.token
	code := binary.BigEndian.Uint32(r.hash[:4]) % 1000000
	fmt.Fprintf(os.Stderr, "\nOpen this link in your browser if it doesn't open automatically:\n%s\n\nEnter this code in Hort: %06d\nWaiting for approval (5 minutes). Press Ctrl+C to cancel.\n", link, code)
	openBrowser(link)

	for {
		select {
		case <-ctx.Done():
			return nil, nil, errors.New("pairing expired — start again in this terminal")
		case <-time.After(2 * time.Second):
			box, err := post(ctx, endpoint+"poll", id)
			if err != nil {
				return nil, nil, err
			}
			if box != "" {
				return r.open(box)
			}
		}
	}
}
