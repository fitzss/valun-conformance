package valun

import (
	"encoding/hex"
	"math/big"
	"strings"
)

// DenialReceiptSchema is the canonical schema and domain tag for denial receipts.
const DenialReceiptSchema = "valun-denial-receipt/1"

var (
	secpP       = mustBigHex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f")
	secpN       = mustBigHex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
	secpGx      = mustBigHex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	secpGy      = mustBigHex("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")
	secpSqrtExp = mustBigHex("3fffffffffffffffffffffffffffffffffffffffffffffffffffffffbfffff0c")
	bigThree    = big.NewInt(3)
	bigSeven    = big.NewInt(7)
	bigZero     = big.NewInt(0)
)

func mustBigHex(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("invalid hex constant")
	}
	return v
}

type secpPoint struct {
	x, y *big.Int // nil represents point at infinity
}

func modP(v *big.Int) *big.Int {
	r := new(big.Int).Mod(v, secpP)
	return r
}

func pointAdd(p1, p2 secpPoint) secpPoint {
	if p1.x == nil {
		return p2
	}
	if p2.x == nil {
		return p1
	}
	var lam *big.Int
	if p1.x.Cmp(p2.x) == 0 {
		sumY := modP(new(big.Int).Add(p1.y, p2.y))
		if sumY.Sign() == 0 {
			return secpPoint{}
		}
		num := new(big.Int).Mul(bigThree, new(big.Int).Mul(p1.x, p1.x))
		den := new(big.Int).Lsh(p1.y, 1)
		denInv := new(big.Int).ModInverse(modP(den), secpP)
		if denInv == nil {
			return secpPoint{}
		}
		lam = modP(new(big.Int).Mul(modP(num), denInv))
	} else {
		num := modP(new(big.Int).Sub(p2.y, p1.y))
		den := modP(new(big.Int).Sub(p2.x, p1.x))
		denInv := new(big.Int).ModInverse(den, secpP)
		if denInv == nil {
			return secpPoint{}
		}
		lam = modP(new(big.Int).Mul(num, denInv))
	}
	x3 := modP(new(big.Int).Sub(new(big.Int).Sub(new(big.Int).Mul(lam, lam), p1.x), p2.x))
	y3 := modP(new(big.Int).Sub(new(big.Int).Mul(lam, new(big.Int).Sub(p1.x, x3)), p1.y))
	return secpPoint{x: x3, y: y3}
}

func pointMul(k *big.Int, p secpPoint) secpPoint {
	if k == nil || p.x == nil {
		return secpPoint{}
	}
	s := new(big.Int).Mod(k, secpN)
	if s.Sign() == 0 {
		return secpPoint{}
	}
	var res secpPoint
	addend := p
	for i := 0; i < s.BitLen(); i++ {
		if s.Bit(i) == 1 {
			res = pointAdd(res, addend)
		}
		addend = pointAdd(addend, addend)
	}
	return res
}

// DecodeCompressedPoint parses and validates a 33-byte SEC1 compressed secp256k1 point.
func DecodeCompressedPoint(b []byte) (x, y *big.Int, err error) {
	if len(b) != 33 || (b[0] != 0x02 && b[0] != 0x03) {
		return nil, nil, newError(ErrInvalidSignature, "compressed secp256k1 point must be 33 bytes with 0x02/0x03 prefix")
	}
	x = new(big.Int).SetBytes(b[1:33])
	if x.Cmp(bigZero) <= 0 || x.Cmp(secpP) >= 0 {
		return nil, nil, newError(ErrInvalidSignature, "secp256k1 x-coordinate out of field range")
	}
	ySq := modP(new(big.Int).Add(new(big.Int).Exp(x, bigThree, secpP), bigSeven))
	y = new(big.Int).Exp(ySq, secpSqrtExp, secpP)
	if modP(new(big.Int).Mul(y, y)).Cmp(ySq) != 0 {
		return nil, nil, newError(ErrInvalidSignature, "point does not lie on secp256k1 curve")
	}
	wantOdd := uint(b[0] & 1)
	if y.Bit(0) != wantOdd {
		y = new(big.Int).Sub(secpP, y)
	}
	return x, y, nil
}

// VerifySchnorr verifies a 65-byte Valun Strong Fiat-Shamir Schnorr signature
// (A33 || z32) against message and 33-byte compressed pubkey33.
// Both z[0] < 0x80 and e[0] < 0x80 are strictly enforced.
func VerifySchnorr(sig65, message, pubkey33 []byte) bool {
	if len(sig65) != 65 || len(pubkey33) != 33 {
		return false
	}
	if sig65[33]&0x80 != 0 {
		return false
	}
	z := new(big.Int).SetBytes(sig65[33:65])
	if z.Sign() <= 0 || z.Cmp(secpN) >= 0 {
		return false
	}
	ax, ay, err := DecodeCompressedPoint(sig65[:33])
	if err != nil {
		return false
	}
	xx, xy, err := DecodeCompressedPoint(pubkey33)
	if err != nil {
		return false
	}
	buf := make([]byte, 0, 33+len(message)+33)
	buf = append(buf, sig65[:33]...)
	buf = append(buf, message...)
	buf = append(buf, pubkey33...)
	eBytes := SumBLAKE2b256(buf)
	if eBytes[0]&0x80 != 0 {
		return false
	}
	e := new(big.Int).SetBytes(eBytes[:])
	if e.Sign() <= 0 || e.Cmp(secpN) >= 0 {
		return false
	}
	g := secpPoint{x: secpGx, y: secpGy}
	lhs := pointMul(z, g)
	rhs := pointAdd(secpPoint{x: ax, y: ay}, pointMul(e, secpPoint{x: xx, y: xy}))
	return lhs.x != nil && rhs.x != nil && lhs.x.Cmp(rhs.x) == 0 && lhs.y.Cmp(rhs.y) == 0
}

// DomainDigest computes BLAKE2b256(UTF8(tag) || 0x00 || canonicalJSON).
func DomainDigest(tag string, canonicalJSON []byte) ([32]byte, error) {
	if strings.IndexByte(tag, 0x00) >= 0 {
		return [32]byte{}, newError(ErrInvalidConfig, "domain tag must not contain NUL byte")
	}
	buf := make([]byte, 0, len(tag)+1+len(canonicalJSON))
	buf = append(buf, tag...)
	buf = append(buf, 0x00)
	buf = append(buf, canonicalJSON...)
	return SumBLAKE2b256(buf), nil
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// VerifySignedReceipt verifies a signed JSON receipt map under domainTag.
// Requires a strict 130-character lowercase hex signature and a 66-hex compressed pubkey.
func VerifySignedReceipt(domainTag string, receipt map[string]any, signerPubkeyHex string) bool {
	if domainTag == "" || receipt == nil || len(signerPubkeyHex) != 66 {
		return false
	}
	sigHex, ok := receipt["signature"].(string)
	if !ok || len(sigHex) != 130 || !isLowerHex(sigHex) {
		return false
	}
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil || len(sigBytes) != 65 {
		return false
	}
	pkBytes, err := hex.DecodeString(signerPubkeyHex)
	if err != nil || len(pkBytes) != 33 {
		return false
	}
	unsigned := make(map[string]any, len(receipt)-1)
	for k, v := range receipt {
		if k != "signature" {
			unsigned[k] = v
		}
	}
	canon, err := CanonicalizeValue(unsigned)
	if err != nil {
		return false
	}
	dig, err := DomainDigest(domainTag, canon)
	if err != nil {
		return false
	}
	return VerifySchnorr(sigBytes, dig[:], pkBytes)
}

// VerifyDenialReceipt verifies a `valun-denial-receipt/1` receipt map.
func VerifyDenialReceipt(receipt map[string]any, rootAgentPubkeyHex string) bool {
	if receipt == nil {
		return false
	}
	schema, ok := receipt["schema"].(string)
	if !ok || schema != DenialReceiptSchema {
		return false
	}
	return VerifySignedReceipt(DenialReceiptSchema, receipt, rootAgentPubkeyHex)
}

// VerifyDenialReceiptJSON parses a raw strict JSON `valun-denial-receipt/1`
// payload (rejecting duplicate keys and floats) and verifies its signature.
func VerifyDenialReceiptJSON(raw []byte, rootAgentPubkeyHex string) bool {
	val, err := ParseStrictJSON(raw, JSONOptions{
		MaxDepth:      DefaultMaxJSONDepth,
		RejectFloats:  true,
		RequireObject: true,
	})
	if err != nil {
		return false
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return false
	}
	return VerifyDenialReceipt(obj, rootAgentPubkeyHex)
}
