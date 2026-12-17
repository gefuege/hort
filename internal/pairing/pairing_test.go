package pairing

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"testing"
)

// Generated with the browser's parsePairingToken and sealPairing, using
// synthetic CLI scalar 0x01*32, account 0x02*16 and vault key 0x03*32.
func TestBrowserApproval(t *testing.T) {
	private, err := ecdh.P256().NewPrivateKey(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	meta := []byte(`{"account":"","action":"enroll","name":"pc-s16e"}`)
	r := request{private: private, hash: sha256.Sum256(append(private.PublicKey().Bytes(), meta...))}
	const box = "BP7g1S5v0e0sKo4rTZwXPDeocdBMs2ABygidN1XDessLbamdpT5Gv6O3qVb2t_uc98syjMJ7qvDQw9eBBXrhj6mTa5xi5Z6sUmgBPYG_tuswB9kQ40YE2X0RnL9-ea-tFxWupFxe-TmRCy2-a_xWZ-UH5FKgl8W_X7jsgolUud1JQ9bf1c012hzG5EtC"
	id, vk, err := r.open(box)
	if err != nil || !bytes.Equal(id, bytes.Repeat([]byte{2}, 16)) || !bytes.Equal(vk, bytes.Repeat([]byte{3}, 32)) {
		t.Fatalf("browser approval failed: %v", err)
	}
	for _, i := range []int{0, 65, 77, 140} {
		b, _ := encoding.DecodeString(box)
		b[i] ^= 1
		if _, _, err := r.open(encoding.EncodeToString(b)); err == nil {
			t.Errorf("accepted modified byte %d", i)
		}
	}
	other, err := newRequest("pc-s16e", "enroll", "")
	if err != nil {
		t.Fatal(err)
	}
	other.hash = r.hash
	if _, _, err := other.open(box); err == nil {
		t.Error("wrong recipient accepted")
	}
	r.hash[0] ^= 1
	if _, _, err := r.open(box); err == nil {
		t.Error("wrong request accepted")
	}
}
