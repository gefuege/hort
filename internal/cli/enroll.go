package cli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/gefuege/hort/internal/vault"
)

func enrollmentDeviceName() string {
	name, err := os.Hostname()
	if err != nil || strings.TrimSpace(name) == "" {
		return defaultDeviceName()
	}
	return name
}

// promptEnrollment only reads the public choices. Secret Key and passphrase
// continue through the existing no-echo terminal prompts.
func promptEnrollment(in io.Reader, out io.Writer, name string) (accountID, deviceName string, browser bool, err error) {
	r := bufio.NewReader(in)
	read := func(prompt string) (string, error) {
		fmt.Fprint(out, prompt)
		line, err := r.ReadString('\n')
		if err != nil {
			return "", fmt.Errorf("reading enrollment choice: %w", err)
		}
		return strings.TrimSpace(line), nil
	}
	if name == "" {
		name = enrollmentDeviceName()
		chosen, err := read(fmt.Sprintf("Device name [%s]: ", name))
		if err != nil {
			return "", "", false, err
		}
		if chosen != "" {
			name = chosen
		}
	}
	for {
		choice, err := read("Connect through [browser] or manually with your Emergency Kit: ")
		if err != nil {
			return "", "", false, err
		}
		switch strings.ToLower(choice) {
		case "", "browser", "b":
			return "", name, true, nil
		case "manual", "m":
			fmt.Fprintln(out, "Find the full 26-character Account ID in your Emergency Kit, click the Account ID in your Hort browser header to copy it, or run `hort status` on another device.")
			for {
				accountID, err := read("Account ID: ")
				if err != nil {
					return "", "", false, err
				}
				if _, err := parseEnrollmentAccountID(accountID); err != nil {
					fmt.Fprintln(out, err)
					continue
				}
				return accountID, name, false, nil
			}
		default:
			fmt.Fprintln(out, "Choose browser or manual.")
		}
	}
}

func parseEnrollmentAccountID(text string) ([]byte, error) {
	id, err := vault.ParseAccountID(text)
	if err == nil {
		return id, nil
	}
	if n := len(vault.NormalizeCrockford(text)); n > 0 && n < 26 {
		return nil, fmt.Errorf("that Account ID is too short; use the full 26-character Account ID from your Emergency Kit, the browser header copy action, or `hort status` on another device, not a short ID")
	}
	return nil, fmt.Errorf("invalid Account ID; copy the full 26-character Account ID from your Emergency Kit, the browser header copy action, or `hort status` on another device")
}
