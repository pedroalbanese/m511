// SPDX-License-Identifier: ISC
//
// Copyright (c) 2026 Pedro F. Albanese
//
// Package m511 implements ECDH over the M-511 Montgomery curve,
// using Fiat-Crypto-generated field arithmetic,
// with an API compatible with the EDGETk e521 package.
//
// References:
//   - Diego F. Aranha, Paulo S. L. M. Barreto, Geovandro C. C. F. Pereira,
//     Jefferson Ricardini, "A note on high-security general-purpose
//     elliptic curves", 2013. https://eprint.iacr.org/2013/647
//   - https://std.neuromancer.sk/other/M-511
//   - RFC 7748 (Curve25519/Curve448) — model for the Montgomery ladder
//   - Fiat-Crypto: https://github.com/mit-plv/fiat-crypto
//
// SECURITY WARNING:
//
//   Field arithmetic is implemented using Fiat-Crypto-generated routines.
//   However, this alone does not guarantee that the entire implementation
//   is constant-time. The Montgomery ladder, scalar handling, conversions,
//   validation, compiler output, and surrounding code must also be audited
//   before making any constant-time or side-channel resistance claims.
package m511

import (
	"crypto/rand"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
)

// ============================================================================
// Parâmetros (big-endian puro: byte 0 = MSB, byte 63 = LSB)
// ============================================================================

var (
	pBytes          = mustHex64BE("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF45")
	aBytes          = mustHex64BE("00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000081806")
	orderBytes      = mustHex64BE("100000000000000000000000000000000000000000000000000000000000000017B5FEFF30C7F5677AB2AEEBD13779A2AC125042A6AA10BFA54C15BAB76BAF1B")
	cofactorBytes   = mustHex64BE("00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000008")
	generatorXBytes = mustHex64BE("00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000005")
)

func mustHex64BE(s string) [64]byte {
	var out [64]byte
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	if len(b) != 64 {
		panic(fmt.Sprintf("m511: expected 64 bytes, got %d", len(b)))
	}
	copy(out[:], b)
	return out
}

// ============================================================================
// Constantes em Montgomery
// ============================================================================

var (
	m511OneMont    m511MontgomeryDomainFieldElement
	m511A24Mont    m511MontgomeryDomainFieldElement
	m511A2Mont     m511MontgomeryDomainFieldElement
	m511Zero       m511MontgomeryDomainFieldElement
	m511R2Mont     m511MontgomeryDomainFieldElement
	m511SqrtM1Mont m511MontgomeryDomainFieldElement
)

// R² = 2^1024 mod p = 0x22264 (big-endian puro: 22264 no final)
var m511R2Bytes = mustHex64BE("00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000022264")

func init() {
	// R² primeiro (usado por toMontgomery)
	var r2LE [64]uint8
	for i := 0; i < 64; i++ {
		r2LE[i] = m511R2Bytes[63-i]
	}
	var r2NonMont [8]uint64
	m511FromBytes(&r2NonMont, &r2LE)
	copy(m511R2Mont[:], r2NonMont[:])

	// Agora toMontgomery pode usar m511R2Mont
	// 1 em Montgomery (big-endian puro: 1 no último byte)
	var oneB [64]uint8
	oneB[63] = 1
	m511OneMont = toMontgomery(oneB)

	// A em Montgomery (big-endian puro: aBytes)
	var aB [64]uint8
	copy(aB[:], aBytes[:])
	m511A2Mont = toMontgomery(aB)

	// a24 = 0x020601 (big-endian puro: 02 06 01 no final)
	a24B := mustHex64BE("00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000020601")
	var a24U [64]uint8
	copy(a24U[:], a24B[:])
	m511A24Mont = toMontgomery(a24U)

	// Para p ≡ 5 (mod 8), sqrt(-1) = 2^((p-1)/4) mod p.
	var twoB [64]uint8
	twoB[63] = 2
	twoMont := toMontgomery(twoB)
	m511SqrtM1Mont = montExp(&twoMont, pMinus1Div4)
}

// ============================================================================
// Conversão real <-> Montgomery (big-endian puro ↔ little-endian Fiat)
// ============================================================================

// toMontgomery converte um elemento em big-endian puro para o domínio de
// Montgomery. Internamente, m511FromBytes espera little-endian, então os
// bytes são invertidos antes da conversão.
func toMontgomery(b [64]uint8) m511MontgomeryDomainFieldElement {
	// big-endian puro → little-endian
	var bLE [64]uint8
	for i := 0; i < 64; i++ {
		bLE[i] = b[63-i]
	}
	var xNonMont [8]uint64
	m511FromBytes(&xNonMont, &bLE)
	var xAsMont m511MontgomeryDomainFieldElement
	copy(xAsMont[:], xNonMont[:])
	var out m511MontgomeryDomainFieldElement
	m511Mul(&out, &xAsMont, &m511R2Mont)
	return out
}

// fromMontgomery converte um elemento do domínio de Montgomery para
// big-endian puro. Internamente, m511ToBytes retorna little-endian, então
// os bytes são invertidos depois da conversão.
func fromMontgomery(m *m511MontgomeryDomainFieldElement) [64]byte {
	var oneB [64]uint8
	oneB[63] = 1
	var oneLE [64]uint8
	for i := 0; i < 64; i++ {
		oneLE[i] = oneB[63-i]
	}
	var oneNonMont [8]uint64
	m511FromBytes(&oneNonMont, &oneLE)
	var oneAsMont m511MontgomeryDomainFieldElement
	copy(oneAsMont[:], oneNonMont[:])
	var out m511MontgomeryDomainFieldElement
	m511Mul(&out, m, &oneAsMont)
	var outArr [8]uint64
	copy(outArr[:], out[:])
	var u [64]uint8
	m511ToBytes(&u, &outArr)
	// little-endian → big-endian puro
	var b [64]byte
	for i := 0; i < 64; i++ {
		b[i] = u[63-i]
	}
	return b
}

// ============================================================================
// Tipos
// ============================================================================

type Point struct {
	X, Y [64]byte
}

type PublicKey struct {
	Point
	Curve *Curve
}

type PrivateKey struct {
	D     [64]byte
	Curve *Curve
}

type Curve struct {
	Name     string
	P        [64]byte
	A        [64]byte
	Order    [64]byte
	Cofactor [64]byte
	Gx       [64]byte
	BitSize  int
}

var (
	initOnce sync.Once
	curve    *Curve
)

func initCurve() {
	curve = &Curve{
		Name:     "M-511",
		P:        pBytes,
		A:        aBytes,
		Order:    orderBytes,
		Cofactor: cofactorBytes,
		Gx:       generatorXBytes,
		BitSize:  511,
	}
}

func M511() *Curve {
	initOnce.Do(initCurve)
	return curve
}

// ============================================================================
// Helpers (big-endian puro)
// ============================================================================

func bytesLess(a, b [64]byte) bool {
	for i := 0; i < 64; i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

func bytesIsZero(a [64]byte) bool {
	for i := 0; i < 64; i++ {
		if a[i] != 0 {
			return false
		}
	}
	return true
}

// ============================================================================
// Operações de campo
// ============================================================================

func montAdd(a, b *m511MontgomeryDomainFieldElement) m511MontgomeryDomainFieldElement {
	var r m511MontgomeryDomainFieldElement
	m511Add(&r, a, b)
	return r
}

func montSub(a, b *m511MontgomeryDomainFieldElement) m511MontgomeryDomainFieldElement {
	var r m511MontgomeryDomainFieldElement
	m511Sub(&r, a, b)
	return r
}

func montMul(a, b *m511MontgomeryDomainFieldElement) m511MontgomeryDomainFieldElement {
	var r m511MontgomeryDomainFieldElement
	m511Mul(&r, a, b)
	return r
}

func montSqr(a *m511MontgomeryDomainFieldElement) m511MontgomeryDomainFieldElement {
	var r m511MontgomeryDomainFieldElement
	m511Square(&r, a)
	return r
}

func montOpp(a *m511MontgomeryDomainFieldElement) m511MontgomeryDomainFieldElement {
	var r m511MontgomeryDomainFieldElement
	m511Opp(&r, a)
	return r
}

func montEq(a, b *m511MontgomeryDomainFieldElement) bool {
	return fromMontgomery(a) == fromMontgomery(b)
}

// ============================================================================
// Expoentes (big-endian puro, para o loop bit a bit)
// ============================================================================

var (
	pMinus2        = mustHex64BE("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF43")
	pPlus3Div8     = mustHex64BE("0FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE9")
	pMinus1Div4    = mustHex64BE("1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD1")
	pMinus1Div2    = mustHex64BE("3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA2")
	fullOrderBytes = shiftLeft3(orderBytes)
)

func shiftLeft3(in [64]byte) [64]byte {
	var out [64]byte
	carry := byte(0)

	for i := 63; i >= 0; i-- {
		out[i] = (in[i] << 3) | carry
		carry = in[i] >> 5
	}

	return out
}

// ============================================================================
// Exponenciação (big-endian puro)
// ============================================================================

func montExp(base *m511MontgomeryDomainFieldElement, exp [64]byte) m511MontgomeryDomainFieldElement {
	result := m511OneMont
	b := *base
	for i := 0; i < 64; i++ {
		byteVal := exp[i]
		for bit := 7; bit >= 0; bit-- {
			result = montSqr(&result)
			if (byteVal>>uint(bit))&1 == 1 {
				result = montMul(&result, &b)
			}
		}
	}
	return result
}

func montInv(a *m511MontgomeryDomainFieldElement) m511MontgomeryDomainFieldElement {
	return montExp(a, pMinus2)
}

func montSqrt(a *m511MontgomeryDomainFieldElement) (m511MontgomeryDomainFieldElement, bool) {
	// p = 5 (mod 8): r = a^((p+3)/8), with a correction by sqrt(-1)
	// when the first candidate squares to -a instead of a.
	r := montExp(a, pPlus3Div8)
	sq := montSqr(&r)
	if !montEq(&sq, a) {
		r = montMul(&r, &m511SqrtM1Mont)
		sq = montSqr(&r)
	}
	if !montEq(&sq, a) {
		return m511MontgomeryDomainFieldElement{}, false
	}
	return r, true
}

// ============================================================================
// Escada de Montgomery (big-endian puro)
// ============================================================================

func montgomeryCSwap(swap uint64, a, b *m511MontgomeryDomainFieldElement) {
	var aa, bb, outA, outB [8]uint64
	copy(aa[:], a[:])
	copy(bb[:], b[:])
	m511Selectznz(&outA, m511Uint1(swap), &aa, &bb)
	m511Selectznz(&outB, m511Uint1(swap), &bb, &aa)
	copy(a[:], outA[:])
	copy(b[:], outB[:])
}

func montgomeryLadder(x m511MontgomeryDomainFieldElement, k [64]byte) m511MontgomeryDomainFieldElement {
	x1 := x
	x2 := m511OneMont
	z2 := m511Zero
	x3 := x
	z3 := m511OneMont
	var swap uint64

	// Número fixo de iterações: não depende do comprimento do escalar.
	for t := 0; t < 512; t++ {
		byteIdx := t / 8
		bitIdx := uint(7 - (t % 8))
		kt := uint64((k[byteIdx] >> bitIdx) & 1)
		swap ^= kt
		montgomeryCSwap(swap, &x2, &x3)
		montgomeryCSwap(swap, &z2, &z3)
		swap = kt

		A := montAdd(&x2, &z2)
		AA := montSqr(&A)
		B := montSub(&x2, &z2)
		BB := montSqr(&B)
		E := montSub(&AA, &BB)
		C := montAdd(&x3, &z3)
		D := montSub(&x3, &z3)
		DA := montMul(&D, &A)
		CB := montMul(&C, &B)

		daPlusCb := montAdd(&DA, &CB)
		x3 = montSqr(&daPlusCb)
		daMinusCb := montSub(&DA, &CB)
		daMinusCbSq := montSqr(&daMinusCb)
		z3 = montMul(&x1, &daMinusCbSq)
		x2 = montMul(&AA, &BB)
		a24E := montMul(&m511A24Mont, &E)
		t3 := montAdd(&a24E, &AA)
		z2 = montMul(&E, &t3)
	}

	montgomeryCSwap(swap, &x2, &x3)
	montgomeryCSwap(swap, &z2, &z3)
	z2Inv := montInv(&z2)
	return montMul(&x2, &z2Inv)
}

// ============================================================================
// Validação e recuperação de Y
// ============================================================================

func isOnCurveMont(x m511MontgomeryDomainFieldElement) bool {
	x2 := montSqr(&x)
	x3 := montMul(&x2, &x)
	ax2 := montMul(&m511A2Mont, &x2)
	sum := montAdd(&x3, &ax2)
	rhs := montAdd(&sum, &x)

	if montEq(&rhs, &m511Zero) {
		return true
	}
	leg := montExp(&rhs, pMinus1Div2)
	return montEq(&leg, &m511OneMont)
}

func recoverYMont(x m511MontgomeryDomainFieldElement) (m511MontgomeryDomainFieldElement, bool) {
	x2 := montSqr(&x)
	x3 := montMul(&x2, &x)
	ax2 := montMul(&m511A2Mont, &x2)
	sum := montAdd(&x3, &ax2)
	rhs := montAdd(&sum, &x)

	y, ok := montSqrt(&rhs)
	if !ok {
		return m511MontgomeryDomainFieldElement{}, false
	}
	yb := fromMontgomery(&y)
	if yb[63]&1 == 1 {
		y = montOpp(&y)
	}
	return y, true
}

// ============================================================================
// Geração de chaves
// ============================================================================

func GenerateKey() (*PrivateKey, *PublicKey, error) {
	return GenerateKeyWithReader(rand.Reader)
}

func GenerateKeyWithReader(reader io.Reader) (*PrivateKey, *PublicKey, error) {
	if reader == nil {
		reader = rand.Reader
	}
	curve := M511()
	for {
		var d [64]byte
		if _, err := io.ReadFull(reader, d[:]); err != nil {
			return nil, nil, err
		}
		if bytesIsZero(d) || !bytesLess(d, curve.Order) {
			continue
		}
		priv := &PrivateKey{D: d, Curve: curve}
		pub := priv.Public()
		return priv, pub, nil
	}
}

func (priv *PrivateKey) Public() *PublicKey {
	curve := priv.Curve
	if curve == nil {
		curve = M511()
		priv.Curve = curve
	}
	xMont := toMontgomery(curve.Gx)
	pubXMont := montgomeryLadder(xMont, priv.D)
	pubXB := fromMontgomery(&pubXMont)
	pubYMont, _ := recoverYMont(pubXMont)
	pubYB := fromMontgomery(&pubYMont)
	return &PublicKey{
		Point: Point{X: pubXB, Y: pubYB},
		Curve: curve,
	}
}

func (priv *PrivateKey) GetPublic() *PublicKey {
	return priv.Public()
}

func NewPublicKey(x, y [64]byte) *PublicKey {
	return &PublicKey{
		Point: Point{X: x, Y: y},
		Curve: M511(),
	}
}

// ============================================================================
// ECDH
// ============================================================================

func (priv *PrivateKey) ECDH(pub *PublicKey) ([64]byte, error) {
	var zero [64]byte
	if pub == nil {
		return zero, errors.New("m511: invalid public key")
	}
	curve := priv.Curve
	if curve == nil {
		curve = M511()
		priv.Curve = curve
	}
	if !bytesLess(pub.X, curve.P) {
		return zero, errors.New("m511: x-coordinate out of field range")
	}
	if !curve.IsOnCurve(pub.X) {
		return zero, errors.New("m511: point is not on the curve")
	}
	xMont := toMontgomery(pub.X)
	sharedMont := montgomeryLadder(xMont, priv.D)
	shared := fromMontgomery(&sharedMont)
	if bytesIsZero(shared) {
		return zero, errors.New("m511: shared secret is the point at infinity")
	}
	return shared, nil
}

// ============================================================================
// Validação
// ============================================================================

func (curve *Curve) IsOnCurve(x [64]byte) bool {
	if !bytesLess(x, curve.P) {
		return false
	}
	xMont := toMontgomery(x)
	return isOnCurveMont(xMont)
}

func (curve *Curve) IsInSubgroup(x [64]byte) bool {
    if !curve.IsOnCurve(x) {
        return false
    }

    xMont := toMontgomery(x)
    resultMont := montgomeryLadder(xMont, fullOrderBytes)
    result := fromMontgomery(&resultMont)

    return bytesIsZero(result)
}

func (curve *Curve) recoverY(x [64]byte) ([64]byte, bool) {
	xMont := toMontgomery(x)
	yMont, ok := recoverYMont(xMont)
	if !ok {
		return [64]byte{}, false
	}
	return fromMontgomery(&yMont), true
}

// ============================================================================
// Serialização
// ============================================================================

func (pub *PublicKey) Marshal() []byte { return pub.X[:] }

func UnmarshalPublicKey(data []byte) (*PublicKey, error) {
	if len(data) != 64 {
		return nil, errors.New("m511: invalid length")
	}
	curve := M511()
	var x [64]byte
	copy(x[:], data)
	if !bytesLess(x, curve.P) {
		return nil, errors.New("m511: x-coordinate out of field range")
	}
	y, _ := curve.recoverY(x)
	return &PublicKey{Point: Point{X: x, Y: y}, Curve: curve}, nil
}

func (priv *PrivateKey) MarshalPrivateKey() []byte { return priv.D[:] }

func UnmarshalPrivateKey(data []byte) (*PrivateKey, error) {
	if len(data) != 64 {
		return nil, errors.New("m511: invalid length")
	}
	curve := M511()
	var d [64]byte
	copy(d[:], data)
	if bytesIsZero(d) || !bytesLess(d, curve.Order) {
		return nil, errors.New("m511: private scalar out of range")
	}
	return &PrivateKey{D: d, Curve: curve}, nil
}

func (pub *PublicKey) Hex() string { return hex.EncodeToString(pub.X[:]) }

func (pub *PublicKey) Equal(other *PublicKey) bool {
	if pub == nil || other == nil {
		return false
	}
	return pub.X == other.X
}

// ============================================================================
// PKCS#8 e PKIX
// ============================================================================

var oidM511 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1, 1}

type pkAlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type pkcs8PrivateKey struct {
	Version             int
	PrivateKeyAlgorithm pkAlgorithmIdentifier
	PrivateKey          []byte
}

type pkixPublicKey struct {
	Algorithm        pkAlgorithmIdentifier
	SubjectPublicKey asn1.BitString
}

func (priv *PrivateKey) MarshalPKCS8PrivateKey() ([]byte, error) {
	curve := priv.Curve
	if curve == nil {
		curve = M511()
		priv.Curve = curve
	}
	if bytesIsZero(priv.D) || !bytesLess(priv.D, curve.Order) {
		return nil, errors.New("m511: private scalar out of range")
	}
	info := pkcs8PrivateKey{
		Version: 0,
		PrivateKeyAlgorithm: pkAlgorithmIdentifier{
			Algorithm:  oidM511,
			Parameters: asn1.RawValue{Tag: asn1.TagOID},
		},
		PrivateKey: priv.D[:],
	}
	return asn1.Marshal(info)
}

func ParsePKCS8PrivateKey(der []byte) (*PrivateKey, error) {
	var info pkcs8PrivateKey
	if _, err := asn1.Unmarshal(der, &info); err != nil {
		return nil, fmt.Errorf("m511: failed to parse PKCS#8: %w", err)
	}
	if !info.PrivateKeyAlgorithm.Algorithm.Equal(oidM511) {
		return nil, errors.New("m511: invalid OID in PKCS#8")
	}
	if len(info.PrivateKey) != 64 {
		return nil, fmt.Errorf("m511: invalid length: %d", len(info.PrivateKey))
	}
	curve := M511()
	var d [64]byte
	copy(d[:], info.PrivateKey)
	if bytesIsZero(d) || !bytesLess(d, curve.Order) {
		return nil, errors.New("m511: private scalar out of range")
	}
	return &PrivateKey{D: d, Curve: curve}, nil
}

func ParsePrivateKey(der []byte) (*PrivateKey, error) {
	return ParsePKCS8PrivateKey(der)
}

func (pub *PublicKey) MarshalPKIXPublicKey() ([]byte, error) {
	curve := pub.Curve
	if curve == nil {
		curve = M511()
		pub.Curve = curve
	}
	if !bytesLess(pub.X, curve.P) {
		return nil, errors.New("m511: X-coordinate out of field range")
	}
	if !curve.IsOnCurve(pub.X) {
		return nil, errors.New("m511: point is not on the curve")
	}
	info := pkixPublicKey{
		Algorithm: pkAlgorithmIdentifier{
			Algorithm:  oidM511,
			Parameters: asn1.RawValue{Tag: asn1.TagOID},
		},
		SubjectPublicKey: asn1.BitString{
			Bytes:     pub.X[:],
			BitLength: 64 * 8,
		},
	}
	return asn1.Marshal(info)
}

func (pub *PublicKey) MarshalPKCS8PublicKey() ([]byte, error) {
	return pub.MarshalPKIXPublicKey()
}

func ParsePKIXPublicKey(der []byte) (*PublicKey, error) {
	var info pkixPublicKey
	if _, err := asn1.Unmarshal(der, &info); err != nil {
		return nil, fmt.Errorf("m511: failed to parse PKIX: %w", err)
	}
	if !info.Algorithm.Algorithm.Equal(oidM511) {
		return nil, errors.New("m511: invalid OID in PKIX")
	}
	if len(info.SubjectPublicKey.Bytes) != 64 {
		return nil, fmt.Errorf("m511: invalid length: %d", len(info.SubjectPublicKey.Bytes))
	}
	curve := M511()
	var x [64]byte
	copy(x[:], info.SubjectPublicKey.Bytes)
	if !bytesLess(x, curve.P) {
		return nil, errors.New("m511: X-coordinate out of field range")
	}
	if !curve.IsOnCurve(x) {
		return nil, errors.New("m511: point is not on the curve")
	}
	y, _ := curve.recoverY(x)
	return &PublicKey{Point: Point{X: x, Y: y}, Curve: curve}, nil
}

// ============================================================================
// Utilidades
// ============================================================================

func HexPrefix(x [64]byte, n int) string {
	s := hex.EncodeToString(x[:])
	if len(s) < n {
		return s
	}
	return s[:n]
}

func MontgomeryLadder(curve *Curve, x [64]byte, k [64]byte) [64]byte {
	xMont := toMontgomery(x)
	r := montgomeryLadder(xMont, k)
	return fromMontgomery(&r)
}

// CompressPoint mantém o formato original:
// 64 bytes big-endian contendo exclusivamente X.
func (curve *Curve) CompressPoint(x, y [64]byte) []byte {
	out := make([]byte, 64)
	copy(out, x[:])
	return out
}
