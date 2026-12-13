package veilgate

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The handshake envelope against the vector of the JS reference implementation.
func TestEnvelopeMatchesTheReference(t *testing.T) {
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Token string `json:"token"`
		Open  struct {
			OKM              string `json:"okm"`
			RequestPlain     string `json:"requestPlain"`
			RequestEnvelope  string `json:"requestEnvelope"`
			ResponsePlain    string `json:"responsePlain"`
			ResponseEnvelope string `json:"responseEnvelope"`
		} `json:"open"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	keys, err := DeriveEnvelopeKeys(f.Token)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(append(append([]byte{}, keys.C2S...), keys.S2C...)); got != f.Open.OKM {
		t.Fatalf("envelope keys = %s", got)
	}
	request, response := unhex(t, f.Open.RequestEnvelope), unhex(t, f.Open.ResponseEnvelope)
	plain, err := OpenEnvelope(keys.C2S, EnvelopeRequestAAD(), request)
	if err != nil || string(plain) != f.Open.RequestPlain {
		t.Fatalf("request: %q %v", plain, err)
	}
	plain, err = OpenEnvelope(keys.S2C, EnvelopeResponseAAD(request), response)
	if err != nil || string(plain) != f.Open.ResponsePlain {
		t.Fatalf("response: %q %v", plain, err)
	}
	// An answer is bound to its request, and each direction has its own key.
	other := append([]byte{9}, request[1:]...)
	if _, err := OpenEnvelope(keys.S2C, EnvelopeResponseAAD(other), response); err == nil {
		t.Error("the answer opened against another request")
	}
	if _, err := OpenEnvelope(keys.S2C, EnvelopeRequestAAD(), request); err == nil {
		t.Error("the request opened with the response key")
	}
	sealed, err := SealEnvelope(keys.C2S, EnvelopeRequestAAD(), []byte("hi"))
	if err != nil || len(sealed) != MinEnvelope+2 {
		t.Fatalf("seal: %d %v", len(sealed), err)
	}
	if back, err := OpenEnvelope(keys.C2S, EnvelopeRequestAAD(), sealed); err != nil || string(back) != "hi" {
		t.Fatalf("round trip: %q %v", back, err)
	}
}

func TestFramesAndCompression(t *testing.T) {
	body := []byte{0x89, 'P', 'N', 'G', 0, 0xff, 0x80}
	head, raw, err := Unframe(Frame([]byte(`{"s":200}`), body))
	if err != nil || string(head) != `{"s":200}` || !bytes.Equal(raw, body) {
		t.Fatalf("frame: %q %v %v", head, raw, err)
	}
	if head, raw, err = Unframe(Frame([]byte(`{}`), nil)); err != nil || string(head) != "{}" || raw == nil || len(raw) != 0 {
		t.Fatalf("an empty raw body is still a raw body: %q %v %v", head, raw, err)
	}
	if head, raw, _ = Unframe([]byte(`{"s":200}`)); raw != nil || string(head) != `{"s":200}` {
		t.Fatal("JSON text is not a frame")
	}
	for _, bad := range [][]byte{{1, 0, 0}, {1, 0, 0, 0, 9, 0, 0, 0, 0, '{'}, {1, 0, 0, 0, 1, 0, 0, 0, 9, '{'}} {
		if _, _, err := Unframe(bad); err == nil {
			t.Errorf("frame %v should not parse", bad)
		}
	}

	text := []byte(`{"rows":"` + strings.Repeat("the same words again and again ", 200) + `"}`)
	small := Deflate(text)
	if small[0] != 0 || len(small)*4 > len(text) {
		t.Fatalf("deflate: %d of %d", len(small), len(text))
	}
	if back, err := Inflate(PadJSON(small, 256)); err != nil || !bytes.Equal(back, text) {
		t.Fatalf("inflate: %v", err)
	}
	if short := []byte(`{"s":200}`); !bytes.Equal(Deflate(short), short) {
		t.Error("a short message is left as it is")
	}
	if back, _ := Inflate(text); !bytes.Equal(back, text) {
		t.Error("an uncompressed message passes through")
	}
}
