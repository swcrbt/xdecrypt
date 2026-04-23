package main

import (
	"crypto/rc4"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"
)

func TestDecryptString(t *testing.T) {
	key := "userS-1-5-21-123"
	want := "secret"

	encrypted := encryptForTest(t, key, want)
	got, err := decryptString(key, encrypted)
	if err != nil {
		t.Fatalf("decryptString() error = %v", err)
	}
	if got != want {
		t.Fatalf("decryptString() = %q, want %q", got, want)
	}
}

func TestDecryptStringRejectsWrongKey(t *testing.T) {
	encrypted := encryptForTest(t, "right-key", "secret")
	if _, err := decryptString("wrong-key", encrypted); err == nil {
		t.Fatal("decryptString() error = nil, want checksum mismatch")
	}
}

func TestReadINIUTF16LE(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session.xfp")
	text := "[Connection]\r\nHost=127.0.0.1\r\nPort=22\r\nUserName=root\r\n"
	if err := os.WriteFile(path, append([]byte{0xff, 0xfe}, utf16LE(text)...), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := readINI(path)
	if err != nil {
		t.Fatalf("readINI() error = %v", err)
	}
	if got := cfg.get("Connection", "Host"); got != "127.0.0.1" {
		t.Fatalf("Host = %q, want 127.0.0.1", got)
	}
}

func encryptForTest(t *testing.T, key, plaintext string) string {
	t.Helper()

	keyHash := sha256.Sum256([]byte(key))
	cipher, err := rc4.NewCipher(keyHash[:])
	if err != nil {
		t.Fatal(err)
	}

	body := []byte(plaintext)
	encrypted := make([]byte, len(body))
	cipher.XORKeyStream(encrypted, body)
	sum := sha256.Sum256(body)
	return base64.StdEncoding.EncodeToString(append(encrypted, sum[:]...))
}

func utf16LE(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	out := make([]byte, 0, len(u16)*2)
	for _, v := range u16 {
		out = append(out, byte(v), byte(v>>8))
	}
	return out
}
