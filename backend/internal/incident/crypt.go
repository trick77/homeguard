package incident

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

const keySize = 32

var (
	errKey     = errors.New("the channel key has to be 32 bytes")
	errDecrypt = errors.New("the channel's URL cannot be decrypted: the key changed since it was stored")
)

// box encrypts channel URLs: a copy of the database must not hand out the credentials in them.
type box struct{ aead cipher.AEAD }

func newBox(key []byte) (box, error) {
	if len(key) != keySize { // AES would take a shorter one, as AES-128
		return box{}, errKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return box{}, errKey
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return box{}, err
	}
	return box{aead}, nil
}

// seal returns nonce||ciphertext.
func (b box) seal(s string) []byte {
	return b.aead.Seal(nil, nil, []byte(s), nil) //nolint:gosec // no fixed nonce: this AEAD draws a random one itself
}

func (b box) open(enc []byte) (string, error) {
	plain, err := b.aead.Open(nil, nil, enc, nil)
	if err != nil {
		return "", errDecrypt
	}
	return string(plain), nil
}
