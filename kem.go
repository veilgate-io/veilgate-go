package veilgate

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"errors"
	"fmt"
	"sort"
)

// Suite is one negotiable cipher suite (SPEC §1). Both suites are hybrid: the shared secret stays
// safe as long as either the curve or ML-KEM holds.
type Suite struct {
	ID            string
	Level         int // NIST security level: 3 or 5
	PublicKeySize int
	CipherSize    int

	label     string // key schedule label, "veilgate v2 <id>"
	kemLabel  string // combiner domain separator
	mlkemPK   int    // size of the ML-KEM half of the public key
	mlkemCT   int    // size of the ML-KEM half of the ciphertext
	curve     ecdh.Curve
	curveSeed int // bytes of expanded seed consumed by the curve key
	mlkem1024 bool
}

// Suite identifiers.
const (
	SuiteHybrid768  = "hybrid-768"
	SuiteHybrid1024 = "hybrid-1024"
)

// SharedSecretSize is the size of the combined KEM secret for every suite.
const SharedSecretSize = 32

var (
	hybrid768 = &Suite{
		ID: SuiteHybrid768, Level: 3, PublicKeySize: 1216, CipherSize: 1120,
		label: "veilgate v2 hybrid-768", kemLabel: `\.//^\`, mlkemPK: 1184, mlkemCT: 1088,
		curve: ecdh.X25519(), curveSeed: 32,
	}
	hybrid1024 = &Suite{
		ID: SuiteHybrid1024, Level: 5, PublicKeySize: 1665, CipherSize: 1665,
		label: "veilgate v2 hybrid-1024", kemLabel: "MLKEM1024-P384", mlkemPK: 1568, mlkemCT: 1568,
		curve: ecdh.P384(), curveSeed: 48, mlkem1024: true,
	}
	suites = map[string]*Suite{SuiteHybrid768: hybrid768, SuiteHybrid1024: hybrid1024}
)

// SuiteByID returns the suite with that identifier, or nil.
func SuiteByID(id string) *Suite { return suites[id] }

// SuitesByLevel returns the suites whose level is at least minLevel, weakest first.
func SuitesByLevel(minLevel int) []*Suite {
	var out []*Suite
	for _, s := range suites {
		if s.Level >= minLevel {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Level < out[j].Level })
	return out
}

// ErrBadKey reports a public key or ciphertext that is malformed for the suite.
var ErrBadKey = errors.New("veilgate: malformed key or ciphertext")

// combine is the hybrid combiner shared by both suites:
// SHA3-256(ss_mlkem || ss_curve || ct_curve || pk_curve || label).
func (s *Suite) combine(ssM, ssC, ctC, pkC []byte) []byte {
	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssC)
	h.Write(ctC)
	h.Write(pkC)
	h.Write([]byte(s.kemLabel))
	return h.Sum(nil)
}

// Encapsulate is the server half of the handshake: it produces a ciphertext for the client's
// public key and the 32-byte shared secret. The result is byte-compatible with the noble presets
// ml_kem768_x25519 (X-Wing) and ml_kem1024_p384 used by @veilgate-io/client.
func (s *Suite) Encapsulate(publicKey []byte) (cipherText, sharedSecret []byte, err error) {
	if len(publicKey) != s.PublicKeySize {
		return nil, nil, ErrBadKey
	}
	pkM, pkC := publicKey[:s.mlkemPK], publicKey[s.mlkemPK:]

	var ssM, ctM []byte
	if s.mlkem1024 {
		ek, e := mlkem.NewEncapsulationKey1024(pkM)
		if e != nil {
			return nil, nil, ErrBadKey
		}
		ssM, ctM = ek.Encapsulate()
	} else {
		ek, e := mlkem.NewEncapsulationKey768(pkM)
		if e != nil {
			return nil, nil, ErrBadKey
		}
		ssM, ctM = ek.Encapsulate()
	}

	peer, e := s.curve.NewPublicKey(pkC) // validates the point
	if e != nil {
		return nil, nil, ErrBadKey
	}
	eph, e := s.curve.GenerateKey(rand.Reader)
	if e != nil {
		return nil, nil, fmt.Errorf("veilgate: ephemeral key: %w", e)
	}
	ssC, e := eph.ECDH(peer) // X25519: raw output; P-384: x coordinate
	if e != nil {
		return nil, nil, ErrBadKey
	}
	ctC := eph.PublicKey().Bytes()

	ct := make([]byte, 0, s.CipherSize)
	ct = append(append(ct, ctM...), ctC...)
	return ct, s.combine(ssM, ssC, ctC, pkC), nil
}

// KeyPair is the client half of a suite: it holds the decapsulation keys. The proxy and the
// middleware never need one; it exists for Go clients and for tests.
type KeyPair struct {
	suite  *Suite
	dk768  *mlkem.DecapsulationKey768
	dk1024 *mlkem.DecapsulationKey1024
	curve  *ecdh.PrivateKey
	public []byte
}

// GenerateKeyPair creates a fresh client key pair.
func (s *Suite) GenerateKeyPair() (*KeyPair, error) {
	for range 8 {
		seed := make([]byte, 32)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		kp, err := s.KeyPairFromSeed(seed)
		if err == nil {
			return kp, nil
		}
		if !errors.Is(err, errSeedRejected) {
			return nil, err
		}
	}
	return nil, errSeedRejected
}

var errSeedRejected = errors.New("veilgate: seed does not yield a valid curve scalar")

// KeyPairFromSeed derives a key pair from a 32-byte seed exactly as the noble presets do:
// SHAKE256(seed) is split into the ML-KEM seed (64 bytes) and the curve secret.
func (s *Suite) KeyPairFromSeed(seed []byte) (*KeyPair, error) {
	if len(seed) != 32 {
		return nil, errors.New("veilgate: seed must be 32 bytes")
	}
	expanded := sha3.SumSHAKE256(seed, 64+s.curveSeed)
	kp := &KeyPair{suite: s}
	var pkM []byte
	if s.mlkem1024 {
		dk, err := mlkem.NewDecapsulationKey1024(expanded[:64])
		if err != nil {
			return nil, err
		}
		kp.dk1024, pkM = dk, dk.EncapsulationKey().Bytes()
	} else {
		dk, err := mlkem.NewDecapsulationKey768(expanded[:64])
		if err != nil {
			return nil, err
		}
		kp.dk768, pkM = dk, dk.EncapsulationKey().Bytes()
	}
	priv, err := s.curve.NewPrivateKey(expanded[64:])
	if err != nil {
		return nil, errSeedRejected
	}
	kp.curve = priv
	kp.public = append(pkM, priv.PublicKey().Bytes()...)
	return kp, nil
}

// Suite returns the suite the key pair belongs to.
func (k *KeyPair) Suite() *Suite { return k.suite }

// PublicKey returns the bytes sent as the public-key member of the open request.
func (k *KeyPair) PublicKey() []byte { return append([]byte(nil), k.public...) }

// Decapsulate recovers the shared secret from the server's ciphertext.
func (k *KeyPair) Decapsulate(cipherText []byte) ([]byte, error) {
	s := k.suite
	if len(cipherText) != s.CipherSize {
		return nil, ErrBadKey
	}
	ctM, ctC := cipherText[:s.mlkemCT], cipherText[s.mlkemCT:]
	var ssM []byte
	var err error
	if s.mlkem1024 {
		ssM, err = k.dk1024.Decapsulate(ctM)
	} else {
		ssM, err = k.dk768.Decapsulate(ctM)
	}
	if err != nil {
		return nil, ErrBadKey
	}
	peer, err := s.curve.NewPublicKey(ctC)
	if err != nil {
		return nil, ErrBadKey
	}
	ssC, err := k.curve.ECDH(peer)
	if err != nil {
		return nil, ErrBadKey
	}
	return s.combine(ssM, ssC, ctC, k.public[s.mlkemPK:]), nil
}
