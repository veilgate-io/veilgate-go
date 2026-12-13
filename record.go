package veilgate

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// Protocol constants (SPEC §3).
const (
	Version   = 1
	tagSize   = 16
	MinRecord = 8 + tagSize // counter + GCM tag: the smallest possible record
)

// Keys are the three secrets of a session (SPEC §2).
type Keys struct {
	C2S  []byte // client -> server record key
	S2C  []byte // server -> client record key
	Chan []byte // channel secret (WebSocket/SSE derivation)
}

// DeriveKeys runs the key schedule: HKDF-SHA256 over the shared secret, salted with the token
// and bound to the handshake transcript. The token itself never travels.
func DeriveKeys(suite *Suite, sharedSecret []byte, token string, pk, ct []byte) (Keys, error) {
	salt := sha256.Sum256([]byte(token))
	th := sha256.New()
	th.Write(pk)
	th.Write(ct)
	info := suite.label + string(th.Sum(nil))
	okm, err := hkdf.Key(sha256.New, sharedSecret, salt[:], info, 96)
	if err != nil {
		return Keys{}, err
	}
	return Keys{C2S: okm[0:32], S2C: okm[32:64], Chan: okm[64:96]}, nil
}

// ErrRecord reports a record that is too short or does not authenticate.
var ErrRecord = errors.New("veilgate: record does not open")

func counterBytes(counter uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, counter)
	return b
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func nonce(counter uint64) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[4:], counter)
	return n
}

// RequestAAD is the associated data of a request record.
func RequestAAD() []byte { return []byte("req") }

// ResponseAAD binds a response record to the counter of the request it answers.
func ResponseAAD(requestCounter uint64) []byte {
	return append([]byte("res"), counterBytes(requestCounter)...)
}

// SealRecord builds counter(8) || AES-256-GCM(plain) || tag(16). A counter must never be reused
// with the same key.
func SealRecord(key []byte, counter uint64, aad, plain []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 8, 8+len(plain)+tagSize)
	binary.BigEndian.PutUint64(out, counter)
	return gcm.Seal(out, nonce(counter), plain, aad), nil
}

// RecordCounter reads the counter that prefixes a record.
func RecordCounter(record []byte) (uint64, error) {
	if len(record) < MinRecord {
		return 0, ErrRecord
	}
	return binary.BigEndian.Uint64(record), nil
}

// OpenRecord authenticates and decrypts a record, returning its counter and plaintext.
func OpenRecord(key []byte, aad, record []byte) (counter uint64, plain []byte, err error) {
	counter, err = RecordCounter(record)
	if err != nil {
		return 0, nil, err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return 0, nil, err
	}
	plain, err = gcm.Open(nil, nonce(counter), record[8:], aad)
	if err != nil {
		return 0, nil, ErrRecord
	}
	return counter, plain, nil
}
