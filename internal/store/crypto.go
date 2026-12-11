package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

const (
	keyLen       = 32
	minMasterLen = 32
	blobVersion  = 0x01
	nonceLen     = 12
)

// Keys holds the keys derived from the master secret (DATA_KEY). The zero value is invalid.
type Keys struct {
	enc   []byte // AES-256-GCM key
	index []byte // HMAC-SHA256 key for lookup columns
}

// DeriveKeys derives the encryption and index keys from master (at least 32 bytes).
func DeriveKeys(master []byte) (Keys, error) {
	if len(master) < minMasterLen {
		return Keys{}, fmt.Errorf("data key must be at least %d bytes", minMasterLen)
	}
	enc, err := hkdf.Key(sha256.New, master, nil, "node-alert/v1/enc", keyLen)
	if err != nil {
		return Keys{}, fmt.Errorf("derive keys: %w", err)
	}
	idx, err := hkdf.Key(sha256.New, master, nil, "node-alert/v1/index", keyLen)
	if err != nil {
		return Keys{}, fmt.Errorf("derive keys: %w", err)
	}
	return Keys{enc: enc, index: idx}, nil
}

func (k Keys) valid() bool { return len(k.enc) == keyLen && len(k.index) == keyLen }

// errDecrypt carries no data from the ciphertext or plaintext.
var errDecrypt = errors.New("decrypt failed (wrong key or tampered data)")

func (k Keys) aead() (cipher.AEAD, error) {
	b, err := aes.NewCipher(k.enc)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// seal encrypts v; empty values are stored as NULL. field ("table.column") is bound as AAD.
func (k Keys) seal(field, v string) (any, error) {
	if v == "" {
		return nil, nil
	}
	a, err := k.aead()
	if err != nil {
		return nil, err
	}
	out := make([]byte, 1+nonceLen, 1+nonceLen+len(v)+a.Overhead())
	out[0] = blobVersion
	if _, err := rand.Read(out[1 : 1+nonceLen]); err != nil {
		return nil, err
	}
	return a.Seal(out, out[1:1+nonceLen], []byte(v), []byte(field)), nil
}

// open decrypts a value written by seal; NULL/empty yields "".
func (k Keys) open(field string, blob []byte) (string, error) {
	if len(blob) == 0 {
		return "", nil
	}
	if len(blob) < 1+nonceLen || blob[0] != blobVersion {
		return "", errDecrypt
	}
	a, err := k.aead()
	if err != nil {
		return "", err
	}
	pt, err := a.Open(nil, blob[1:1+nonceLen], blob[1+nonceLen:], []byte(field))
	if err != nil {
		return "", errDecrypt
	}
	return string(pt), nil
}

// hash returns HMAC-SHA256(index key, parts joined by 0x00).
func (k Keys) hash(parts ...string) []byte {
	m := hmac.New(sha256.New, k.index)
	for i, p := range parts {
		if i > 0 {
			m.Write([]byte{0})
		}
		m.Write([]byte(p))
	}
	return m.Sum(nil)
}

func (k Keys) addressIdx(ch, address string) []byte { return k.hash(ch, address) }
func (k Keys) manageIdx(token string) []byte        { return k.hash("manage", token) }
func (k Keys) pendingIdx(token string) []byte       { return k.hash("pending", token) }
func (k Keys) scrapeIdx(token string) []byte        { return k.hash("scrape", token) }
