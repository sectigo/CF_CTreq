// This file is added to a copy of the chain verifier of Sunlight's
// filippo.io/sunlight/chain package (used by Sunlight and TesseraCT), at the version that
// run.mjs selects. run.mjs copies the package's other (non-test) files in beside it, and
// makes its checkSignature() accept every signature, as the models don't verify
// signatures. So this package only builds in that copy.

package chain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// rootKey is the SubjectPublicKeyInfo of the roots that Model() makes up.
var rootKey = func() []byte {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		panic(err)
	}
	return spki
}()

// Model reports whether a Verifier would accept the chain if its signatures were valid and
// the log accepted a suitable root, without any other policy (expiry range, extended key
// usage, or blocked keys). The root may be either the last certificate of the chain itself
// (if it can be a root), or one named by the issuer of the last certificate, which is
// made up.
func Model(rawChain [][]byte, precertificate bool) bool {
	if len(rawChain) == 0 {
		return false
	}
	last := rawChain[len(rawChain)-1]
	var asRoot Roots
	if asRoot.Add(last) == nil {
		if _, err := (&Verifier{Roots: &asRoot}).Verify(rawChain, precertificate); err == nil {
			return true
		}
	}
	c, err := parseCertificate(last)
	if err != nil {
		return false
	}
	var named Roots
	if err := named.Add(madeUpRoot(c.issuer)); err != nil {
		panic("made-up root rejected: " + err.Error())
	}
	_, verr := (&Verifier{Roots: &named}).Verify(rawChain, precertificate)
	return verr == nil
}

// madeUpRoot returns a root certificate with the given (DER) subject name and rootKey.
func madeUpRoot(subject []byte) []byte {
	ecdsaSHA256 := []byte{0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02}
	var b cryptobyte.Builder
	b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1(cryptobyte_asn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) { b.AddASN1Int64(2) })
			b.AddASN1BigInt(big.NewInt(1))
			b.AddBytes(ecdsaSHA256)
			b.AddBytes(subject)
			b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1UTCTime(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC))
				b.AddASN1UTCTime(time.Date(2049, 1, 1, 0, 0, 0, 0, time.UTC))
			})
			b.AddBytes(subject)
			b.AddBytes(rootKey)
		})
		b.AddBytes(ecdsaSHA256)
		b.AddASN1BitString([]byte{0x30, 0x00})
	})
	return b.BytesOrPanic()
}
