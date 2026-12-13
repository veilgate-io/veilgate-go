package veilgate

import (
	"bytes"
	"compress/flate"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// The handshake envelope (SPEC §4). Both handshake messages are sealed with keys derived from the
// token alone, so the handshake shows no field name, suite id or key, and only a holder of the
// token can answer it.
//
//	okm      = HKDF-SHA256(ikm = SHA-256(token), salt = "veilgate v2 open", info = "keys", 64)
//	envelope = nonce(12, random) ‖ AES-256-GCM(key, nonce, aad, plaintext)
//	request  : key okm[0:32],  aad "open"
//	response : key okm[32:64], aad "opened" ‖ nonce of the request
const (
	EnvelopeNonce = 12
	MinEnvelope   = EnvelopeNonce + tagSize
	// SIDBytes is the length of a session id; without a session header it leads the call body.
	SIDBytes = 16
	// CompressMin is the shortest response worth compressing.
	CompressMin = 1024
)

// EnvelopeKeys are the two keys that seal the handshake messages of one token.
type EnvelopeKeys struct {
	C2S []byte
	S2C []byte
}

// DeriveEnvelopeKeys derives the handshake envelope keys of a token.
func DeriveEnvelopeKeys(token string) (EnvelopeKeys, error) {
	ikm := sha256.Sum256([]byte(token))
	okm, err := hkdf.Key(sha256.New, ikm[:], []byte("veilgate v2 open"), "keys", 64)
	if err != nil {
		return EnvelopeKeys{}, err
	}
	return EnvelopeKeys{C2S: okm[0:32], S2C: okm[32:64]}, nil
}

// EnvelopeRequestAAD is the AAD of a handshake request.
func EnvelopeRequestAAD() []byte { return []byte("open") }

// EnvelopeResponseAAD is the AAD of a handshake response: bound to the nonce of its request.
func EnvelopeResponseAAD(request []byte) []byte {
	return append([]byte("opened"), request[:EnvelopeNonce]...)
}

// SealEnvelope returns nonce ‖ AES-256-GCM(plain) with a random nonce.
func SealEnvelope(key, aad, plain []byte) ([]byte, error) {
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, EnvelopeNonce, EnvelopeNonce+len(plain)+tagSize)
	if _, err := rand.Read(out); err != nil {
		return nil, err
	}
	return aead.Seal(out, out[:EnvelopeNonce], plain, aad), nil
}

// OpenEnvelope opens an envelope; ErrRecord when it was not sealed with this key.
func OpenEnvelope(key, aad, envelope []byte) ([]byte, error) {
	if len(envelope) < MinEnvelope {
		return nil, ErrRecord
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, envelope[:EnvelopeNonce], envelope[EnvelopeNonce:], aad)
	if err != nil {
		return nil, ErrRecord
	}
	return plain, nil
}

// Frame is the plaintext of a message whose body is raw bytes (a file, a multipart form):
//
//	0x01 ‖ headLength(4, BE) ‖ bodyLength(4, BE) ‖ head JSON ‖ body
//
// A JSON text never starts with 0x01, so the receiver can tell.
func Frame(head, body []byte) []byte {
	out := make([]byte, 9, 9+len(head)+len(body))
	out[0] = 1
	binary.BigEndian.PutUint32(out[1:], uint32(len(head)))
	binary.BigEndian.PutUint32(out[5:], uint32(len(body)))
	return append(append(out, head...), body...)
}

// ErrMessage reports a framed or compressed message with impossible lengths.
var ErrMessage = errors.New("veilgate: bad frame")

// Unframe splits a record plaintext into its JSON head and, when it is a frame, its raw body.
// raw is nil for a message that is plain JSON text.
func Unframe(plain []byte) (head, raw []byte, err error) {
	if len(plain) == 0 || plain[0] != 1 {
		return plain, nil, nil
	}
	if len(plain) < 9 {
		return nil, nil, ErrMessage
	}
	headLen, bodyLen := uint64(binary.BigEndian.Uint32(plain[1:])), uint64(binary.BigEndian.Uint32(plain[5:]))
	if 9+headLen+bodyLen > uint64(len(plain)) {
		return nil, nil, ErrMessage
	}
	raw = plain[9+headLen : 9+headLen+bodyLen]
	if raw == nil {
		raw = []byte{}
	}
	return plain[9 : 9+headLen], raw, nil
}

// Deflate returns the compressed form of a response plaintext, 0x00 ‖ length(4, BE) ‖ raw DEFLATE,
// or plain itself when it is short or does not shrink.
func Deflate(plain []byte) []byte {
	if len(plain) < CompressMin {
		return plain
	}
	var buf bytes.Buffer
	buf.Write([]byte{0, 0, 0, 0, 0})
	w, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		return plain
	}
	if _, err := w.Write(plain); err != nil || w.Close() != nil || buf.Len() >= len(plain) {
		return plain
	}
	out := buf.Bytes()
	binary.BigEndian.PutUint32(out[1:], uint32(len(out)-5))
	return out
}

// Inflate undoes Deflate; a plaintext that is not compressed is returned as it is.
func Inflate(plain []byte) ([]byte, error) {
	if len(plain) < 5 || plain[0] != 0 {
		return plain, nil
	}
	n := uint64(binary.BigEndian.Uint32(plain[1:]))
	if 5+n > uint64(len(plain)) {
		return nil, ErrMessage
	}
	return io.ReadAll(flate.NewReader(bytes.NewReader(plain[5 : 5+n])))
}

// bodyKind says how a response body travels, by its Content-Type: JSON (or no type) as a value,
// text as a string, anything else, and anything that is not UTF-8, as the bytes themselves.
type bodyKind int

const (
	bodyJSON bodyKind = iota
	bodyText
	bodyBytes
)

func kindOf(contentType string, body []byte) bodyKind {
	t := strings.ToLower(contentType)
	isJSON := t == "" || strings.Contains(t, "json")
	isText := isJSON || strings.HasPrefix(t, "text/") || strings.Contains(t, "xml") || strings.Contains(t, "javascript") ||
		strings.Contains(t, "x-www-form-urlencoded")
	if !isText || !utf8.Valid(body) {
		return bodyBytes
	}
	if isJSON {
		return bodyJSON
	}
	return bodyText
}
