package veilgate

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// Known-answer vectors produced by the JS reference implementation (spec/vectors/gen-vectors.mjs).
type vectorFile struct {
	Token  string   `json:"token"`
	Suites []vector `json:"suites"`
}

type vector struct {
	ID              string `json:"id"`
	PK              string `json:"pk"`
	CT              string `json:"ct"`
	SS              string `json:"ss"`
	OKM             string `json:"okm"`
	RequestCounter  uint64 `json:"requestCounter"`
	RequestPlain    string `json:"requestPlain"`
	RequestRecord   string `json:"requestRecord"`
	ResponseCounter uint64 `json:"responseCounter"`
	ResponsePlain   string `json:"responsePlain"`
	ResponseRecord  string `json:"responseRecord"`
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f vectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Suites) != 2 {
		t.Fatalf("expected vectors for 2 suites, got %d", len(f.Suites))
	}
	return f
}

func forEachVector(t *testing.T, fn func(t *testing.T, suite *Suite, v vector, keys Keys)) {
	f := loadVectors(t)
	for _, v := range f.Suites {
		t.Run(v.ID, func(t *testing.T) {
			suite := SuiteByID(v.ID)
			if suite == nil {
				t.Fatalf("unknown suite %q", v.ID)
			}
			keys, err := DeriveKeys(suite, unhex(t, v.SS), f.Token, unhex(t, v.PK), unhex(t, v.CT))
			if err != nil {
				t.Fatal(err)
			}
			fn(t, suite, v, keys)
		})
	}
}

func TestVectorKeySchedule(t *testing.T) {
	forEachVector(t, func(t *testing.T, _ *Suite, v vector, keys Keys) {
		got := hex.EncodeToString(keys.C2S) + hex.EncodeToString(keys.S2C) + hex.EncodeToString(keys.Chan)
		if got != v.OKM {
			t.Fatalf("okm mismatch\n got %s\nwant %s", got, v.OKM)
		}
	})
}

func TestVectorOpensRequestRecord(t *testing.T) {
	forEachVector(t, func(t *testing.T, _ *Suite, v vector, keys Keys) {
		record := unhex(t, v.RequestRecord)
		counter, plain, err := OpenRecord(keys.C2S, RequestAAD(), record)
		if err != nil {
			t.Fatal(err)
		}
		if counter != v.RequestCounter {
			t.Fatalf("counter %d, want %d", counter, v.RequestCounter)
		}
		if string(plain) != v.RequestPlain {
			t.Fatalf("plain %q, want %q", plain, v.RequestPlain)
		}
		record[len(record)-1] ^= 1 // one flipped bit must not authenticate
		if _, _, err := OpenRecord(keys.C2S, RequestAAD(), record); err == nil {
			t.Fatal("tampered record opened")
		}
		record[len(record)-1] ^= 1
		if _, _, err := OpenRecord(keys.S2C, RequestAAD(), record); err == nil {
			t.Fatal("record opened with the wrong key")
		}
		if _, _, err := OpenRecord(keys.C2S, ResponseAAD(v.RequestCounter), record); err == nil {
			t.Fatal("record opened with the wrong AAD")
		}
	})
}

func TestVectorSealsSameResponseRecord(t *testing.T) {
	forEachVector(t, func(t *testing.T, _ *Suite, v vector, keys Keys) {
		record, err := SealRecord(keys.S2C, v.ResponseCounter, ResponseAAD(v.RequestCounter), []byte(v.ResponsePlain))
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(record); got != v.ResponseRecord {
			t.Fatalf("record mismatch\n got %s\nwant %s", got, v.ResponseRecord)
		}
	})
}

func TestVectorEncapsulateToJSPublicKey(t *testing.T) {
	forEachVector(t, func(t *testing.T, suite *Suite, v vector, _ Keys) {
		pk := unhex(t, v.PK)
		if len(pk) != suite.PublicKeySize {
			t.Fatalf("pk is %d bytes, suite says %d", len(pk), suite.PublicKeySize)
		}
		ct, ss, err := suite.Encapsulate(pk)
		if err != nil {
			t.Fatal(err)
		}
		if len(ct) != suite.CipherSize || len(ct) != len(unhex(t, v.CT)) {
			t.Fatalf("ct is %d bytes, want %d", len(ct), suite.CipherSize)
		}
		if len(ss) != SharedSecretSize {
			t.Fatalf("ss is %d bytes", len(ss))
		}
		if _, _, err := suite.Encapsulate(pk[:len(pk)-1]); err != ErrBadKey {
			t.Fatalf("truncated key: got %v, want ErrBadKey", err)
		}
	})
}

// The vectors' key pair comes from the seed {level, level, ...} (see gen-vectors.mjs). Deriving
// the same public key and decapsulating the JS ciphertext to the JS shared secret pins the seed
// expansion and the combiner of each suite to the noble presets, byte for byte.
func TestVectorDecapsulateJSCiphertext(t *testing.T) {
	forEachVector(t, func(t *testing.T, suite *Suite, v vector, _ Keys) {
		kp, err := suite.KeyPairFromSeed(bytes.Repeat([]byte{byte(suite.Level)}, 32))
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(kp.PublicKey()); got != v.PK {
			t.Fatal("public key derived from the seed differs from the JS public key")
		}
		ss, err := kp.Decapsulate(unhex(t, v.CT))
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(ss); got != v.SS {
			t.Fatalf("shared secret mismatch\n got %s\nwant %s", got, v.SS)
		}
	})
}

func TestEncapsulateDecapsulateRoundTrip(t *testing.T) {
	for _, suite := range SuitesByLevel(0) {
		t.Run(suite.ID, func(t *testing.T) {
			kp, err := suite.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			ct, ss, err := suite.Encapsulate(kp.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			got, err := kp.Decapsulate(ct)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, ss) {
				t.Fatal("client and server derived different secrets")
			}
			ct[len(ct)-1] ^= 1 // a changed curve share changes the secret (or is rejected)
			if other, err := kp.Decapsulate(ct); err == nil && bytes.Equal(other, ss) {
				t.Fatal("tampered ciphertext produced the same secret")
			}
		})
	}
}

func TestSuitesByLevel(t *testing.T) {
	ids := func(list []*Suite) (out []string) {
		for _, s := range list {
			out = append(out, s.ID)
		}
		return
	}
	if got := ids(SuitesByLevel(3)); len(got) != 2 || got[0] != SuiteHybrid768 || got[1] != SuiteHybrid1024 {
		t.Fatalf("level 3: %v", got)
	}
	if got := ids(SuitesByLevel(5)); len(got) != 1 || got[0] != SuiteHybrid1024 {
		t.Fatalf("level 5: %v", got)
	}
	if got := SuitesByLevel(6); len(got) != 0 {
		t.Fatalf("level 6: %v", ids(got))
	}
}
