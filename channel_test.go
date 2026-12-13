package veilgate

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"
)

// Values produced by the JavaScript reference (@veilgate-io/core) for
// chan = 32 × 0x03, sn = 16 × 0x01, cn = 16 × 0x02.
const (
	channelOKM   = "177bcf0310c3c744a5d92c6f6612a0d8f6e9d5d6cfc50d5238ad8c7d5ef26369974069222d415e53e1ebded54d4c7278b863e87df317fdf3a40b421243e98a03"
	channelFrame = "01000868656c6c6f0000000000000000"
	channelC2S2  = "0000000000000002c84030dd244b1e540ca93cd282376e6c168e76ba7df70350c060300a25af1d4a"
	channelS2C2  = "000000000000000222bdbe2f4415cfa218ad793101475cab5776fd98f1e2c43393b7b15be566cd7d"
)

func testChannelKeys(t *testing.T) ChannelKeys {
	t.Helper()
	keys, err := DeriveChannelKeys(bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 16))
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func TestChannelMatchesReference(t *testing.T) {
	keys := testChannelKeys(t)
	if got := hex.EncodeToString(append(append([]byte{}, keys.C2S...), keys.S2C...)); got != channelOKM {
		t.Fatalf("channel keys = %s", got)
	}
	frame := EncodeFrame(FrameText, []byte("hello"), 16)
	if got := hex.EncodeToString(frame); got != channelFrame {
		t.Fatalf("frame = %s", got)
	}
	for _, c := range []struct {
		key  []byte
		aad  []byte
		want string
	}{{keys.C2S, ClientChannelAAD(), channelC2S2}, {keys.S2C, ServerChannelAAD(), channelS2C2}} {
		record, err := SealRecord(c.key, 2, c.aad, frame)
		if err != nil || hex.EncodeToString(record) != c.want {
			t.Fatalf("record = %x, %v", record, err)
		}
		plain, err := OpenChannelRecord(c.key, 2, c.aad, record)
		if err != nil || !bytes.Equal(plain, frame) {
			t.Fatalf("open = %x, %v", plain, err)
		}
		if _, err := OpenChannelRecord(c.key, 3, c.aad, record); err == nil {
			t.Fatal("a record out of order opened")
		}
	}
	if _, err := OpenChannelRecord(keys.S2C, 2, ClientChannelAAD(), mustHex(t, channelC2S2)); err == nil {
		t.Fatal("a record opened with the key of the other direction")
	}
	if _, err := DeriveChannelKeys(make([]byte, 32), make([]byte, 15), make([]byte, 16)); err == nil {
		t.Fatal("a short nonce was accepted")
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFrames(t *testing.T) {
	for _, c := range []struct{ payload, block, want int }{{5, 64, 64}, {5, 0, 8}, {61, 64, 64}, {62, 64, 128}, {0, 16, 16}} {
		f := EncodeFrame(FrameBinary, make([]byte, c.payload), c.block)
		if len(f) != c.want {
			t.Fatalf("payload %d block %d: frame is %d bytes, want %d", c.payload, c.block, len(f), c.want)
		}
		typ, payload, err := DecodeFrame(f)
		if err != nil || typ != FrameBinary || len(payload) != c.payload {
			t.Fatalf("decode: %d %d %v", typ, len(payload), err)
		}
	}
	for _, bad := range [][]byte{{1, 0}, {1, 0, 9, 0}} {
		if _, _, err := DecodeFrame(bad); err == nil {
			t.Fatalf("malformed frame %x decoded", bad)
		}
	}
	if code, reason := DecodeClose(EncodeClose(4001, "끝")); code != 4001 || reason != "끝" {
		t.Fatalf("close = %d %q", code, reason)
	}
	if code, _ := DecodeClose(nil); code != 1005 {
		t.Fatalf("empty close = %d", code)
	}
}

func TestPadJSON(t *testing.T) {
	for _, c := range []struct{ n, block, want int }{{2, 0, 2}, {256, 256, 256}, {257, 256, 512}, {1, 256, 256}} {
		text := []byte("1") // a JSON text of exactly c.n bytes
		if c.n >= 2 {
			text = append(append([]byte{'['}, bytes.Repeat([]byte(" "), c.n-2)...), ']')
		}
		padded := PadJSON(text, c.block)
		if len(padded) != c.want {
			t.Fatalf("n %d block %d: %d bytes, want %d", c.n, c.block, len(padded), c.want)
		}
		var v any
		if err := json.Unmarshal(padded, &v); err != nil {
			t.Fatalf("padded text does not parse: %v", err)
		}
	}
}
