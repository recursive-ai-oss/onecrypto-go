// Package wycheproof reads the Wycheproof test vector files that the tests of
// this module keep in their testdata directories.
package wycheproof

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// Hex is a byte string written in hexadecimal.
type Hex []byte

// UnmarshalText implements encoding.TextUnmarshaler.
func (h *Hex) UnmarshalText(text []byte) error {
	b, err := hex.DecodeString(string(text))
	*h = b
	return err
}

// Load decodes the file at path into v and fails the test if it cannot.
func Load(t testing.TB, path string, v any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
}

// AEAD is the shape of the authenticated encryption files.
type AEAD struct {
	TestGroups []struct {
		IVSize  int `json:"ivSize"`
		TagSize int `json:"tagSize"`
		Tests   []struct {
			ID     int    `json:"tcId"`
			Key    Hex    `json:"key"`
			IV     Hex    `json:"iv"`
			AAD    Hex    `json:"aad"`
			Msg    Hex    `json:"msg"`
			CT     Hex    `json:"ct"`
			Tag    Hex    `json:"tag"`
			Result string `json:"result"`
		} `json:"tests"`
	} `json:"testGroups"`
}
