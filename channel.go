package veilgate

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// Channels (SPEC §13): a WebSocket carried inside the tunnel.
//
//	keys    okm = HKDF-SHA256(ikm = chan, salt = sn ‖ cn, info = "veilgate v2 ws", 64)
//	        c2s = okm[0..32)   s2c = okm[32..64)
//	record  as in §3; AAD "wsc" (client → server) or "wss" (server → client). Counters start at 1
//	        and go up by exactly 1 per record.
//	frame   type(1) ‖ padLength(2) ‖ payload ‖ padLength zero bytes   (every record after the first)
const (
	// ChannelNonce is the length of the two connection nonces, sn (server) and cn (client).
	ChannelNonce = 16

	FrameText   = 1
	FrameBinary = 2
	FrameClose  = 3

	// Close codes the server uses on the outer WebSocket.
	CloseBadFrame     = 4400
	CloseSession      = 4401
	CloseUnauthorized = 4403
	CloseLocked       = 4429
	CloseUpstream     = 4502

	// DefaultPad is the default padding block in bytes.
	DefaultPad = 256
)

// ChannelKeys are the record keys of one WebSocket connection.
type ChannelKeys struct {
	C2S []byte
	S2C []byte
}

// ErrFrame reports a malformed channel frame.
var ErrFrame = errors.New("veilgate: malformed channel frame")

// ClientChannelAAD is the associated data of client → server channel records.
func ClientChannelAAD() []byte { return []byte("wsc") }

// ServerChannelAAD is the associated data of server → client channel records.
func ServerChannelAAD() []byte { return []byte("wss") }

// DeriveChannelKeys derives the keys of one WebSocket connection from the session's chan secret
// and the nonces both sides contributed.
func DeriveChannelKeys(channel, serverNonce, clientNonce []byte) (ChannelKeys, error) {
	if len(serverNonce) != ChannelNonce || len(clientNonce) != ChannelNonce {
		return ChannelKeys{}, errors.New("veilgate: bad channel nonce")
	}
	salt := append(append(make([]byte, 0, 2*ChannelNonce), serverNonce...), clientNonce...)
	okm, err := hkdf.Key(sha256.New, channel, salt, "veilgate v2 ws", 64)
	if err != nil {
		return ChannelKeys{}, err
	}
	return ChannelKeys{C2S: okm[0:32], S2C: okm[32:64]}, nil
}

// OpenChannelRecord opens a channel record, which must carry exactly the expected counter.
func OpenChannelRecord(key []byte, want uint64, aad, record []byte) ([]byte, error) {
	got, err := RecordCounter(record)
	if err != nil || got != want {
		return nil, ErrRecord
	}
	_, plain, err := OpenRecord(key, aad, record)
	return plain, err
}

// EncodeFrame builds type ‖ padLength ‖ payload ‖ zeros, padded so that the frame is a multiple
// of block bytes (block ≤ 1: no padding).
func EncodeFrame(frameType byte, payload []byte, block int) []byte {
	body := 3 + len(payload)
	pad := 0
	if block > 1 {
		pad = min(65535, (block-body%block)%block)
	}
	out := make([]byte, body+pad)
	out[0] = frameType
	binary.BigEndian.PutUint16(out[1:], uint16(pad))
	copy(out[3:], payload)
	return out
}

// DecodeFrame splits a frame into its type and payload.
func DecodeFrame(plain []byte) (frameType byte, payload []byte, err error) {
	if len(plain) < 3 {
		return 0, nil, ErrFrame
	}
	pad := int(binary.BigEndian.Uint16(plain[1:]))
	if 3+pad > len(plain) {
		return 0, nil, ErrFrame
	}
	return plain[0], plain[3 : len(plain)-pad], nil
}

// EncodeClose builds the payload of a close frame: code(2) ‖ reason.
func EncodeClose(code int, reason string) []byte {
	out := make([]byte, 2, 2+len(reason))
	binary.BigEndian.PutUint16(out, uint16(code))
	return append(out, reason...)
}

// DecodeClose reads the payload of a close frame. An empty payload means 1005 (no status).
func DecodeClose(payload []byte) (code int, reason string) {
	if len(payload) < 2 {
		return 1005, ""
	}
	return int(binary.BigEndian.Uint16(payload)), string(payload[2:])
}

// PadJSON pads a JSON text with trailing spaces to a multiple of block bytes, so the length of a
// record shows only which block its message falls in. Trailing whitespace is part of a JSON text
// (RFC 8259 §2), so every receiver parses it as before. block ≤ 1 returns the text unchanged.
func PadJSON(text []byte, block int) []byte {
	if block <= 1 || len(text)%block == 0 {
		return text
	}
	out := make([]byte, (len(text)/block+1)*block)
	n := copy(out, text)
	for i := n; i < len(out); i++ {
		out[i] = ' '
	}
	return out
}
