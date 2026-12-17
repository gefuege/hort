//go:build linux

package cli

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gefuege/hort/internal/vault"
	"golang.org/x/sys/unix"
)

// Exercise the real no-echo terminal reader: a mistyped Secret Key gets another
// prompt, while the correctly typed second entry returns its original bytes.
func TestSecretKeyTypoRetriesInTerminal(t *testing.T) {
	t.Setenv("HORT_SECRET_KEY", "")
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal available: %v", err)
	}
	defer master.Close()
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer slave.Close()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	beforeIn, beforeErr := os.Stdin, os.Stderr
	os.Stdin, os.Stderr = slave, w
	defer func() { os.Stdin, os.Stderr = beforeIn, beforeErr }()
	sk := bytes.Repeat([]byte{0x42}, vault.SecretKeySize)
	entries := []string{"mistyped", vault.FormatSecretKey(sk)}
	finished := make(chan error, 1)
	timer := time.AfterFunc(5*time.Second, func() { _ = master.Close(); _ = slave.Close(); _ = w.Close() })
	defer timer.Stop()
	go func() {
		var output strings.Builder
		buf := make([]byte, 256)
		sent := 0
		for sent < len(entries) {
			n, err := r.Read(buf)
			if err != nil {
				finished <- err
				return
			}
			output.Write(buf[:n])
			if strings.Count(output.String(), "Enter Secret Key: ") <= sent {
				continue
			}
			// The prompt precedes ReadPassword by a few instructions. Wait until
			// echo is disabled before entering even this synthetic test key.
			for {
				state, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
				if err != nil {
					finished <- err
					return
				}
				if state.Lflag&unix.ECHO == 0 {
					break
				}
				time.Sleep(time.Millisecond)
			}
			if _, err := io.WriteString(master, entries[sent]+"\n"); err != nil {
				finished <- err
				return
			}
			sent++
		}
		if !strings.Contains(output.String(), "Secret Key mistyped") {
			finished <- fmt.Errorf("no retry explanation")
			return
		}
		finished <- nil
	}()
	got, err := promptSecretKey()
	if err != nil || !bytes.Equal(got, sk) {
		t.Fatalf("terminal retry: %v", err)
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
}
