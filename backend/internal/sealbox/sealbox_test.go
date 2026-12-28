package sealbox

import (
	"bytes"
	"errors"
	"testing"
)

func newBox(t *testing.T, fill byte) Box {
	t.Helper()
	b, err := New(bytes.Repeat([]byte{fill}, keySize))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBox(t *testing.T) {
	b := newBox(t, 7)
	const secret = "s3cret"
	enc := b.Seal(secret)
	if bytes.Contains(enc, []byte(secret)) {
		t.Error("the sealed value holds the plain one")
	}
	if bytes.Equal(enc, b.Seal(secret)) {
		t.Error("sealed twice alike: the nonce repeats")
	}
	if got, err := b.Open(enc); err != nil || got != secret {
		t.Errorf("open = %q, %v", got, err)
	}
	if _, err := newBox(t, 8).Open(enc); !errors.Is(err, ErrOpen) {
		t.Errorf("another key: %v", err)
	}
	for _, bad := range [][]byte{nil, []byte("short"), enc[:len(enc)-1]} {
		if _, err := b.Open(bad); !errors.Is(err, ErrOpen) {
			t.Errorf("open %x: %v", bad, err)
		}
	}
}

func TestNew_keySize(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33} {
		if _, err := New(make([]byte, n)); !errors.Is(err, ErrKey) {
			t.Errorf("%d bytes: %v", n, err)
		}
	}
}
