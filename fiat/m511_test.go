// SPDX-License-Identifier: ISC
package m511

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"math/big"
	"testing"
)

// ============================================================================
// Testes básicos
// ============================================================================

func TestCurveParams(t *testing.T) {
	c := M511()
	if c.BitSize != 511 {
		t.Fatalf("BitSize = %d, want 511", c.BitSize)
	}
	if c.Name != "M-511" {
		t.Fatalf("Name = %q, want M-511", c.Name)
	}
	if bytesIsZero(c.P) {
		t.Fatal("P is zero")
	}
	if bytesIsZero(c.Order) {
		t.Fatal("Order is zero")
	}
	if bytesIsZero(c.Gx) {
		t.Fatal("Gx is zero")
	}
}

func TestGeneratorOnCurve(t *testing.T) {
	c := M511()
	if !c.IsOnCurve(c.Gx) {
		t.Fatal("generator X not on curve")
	}
}

// ============================================================================
// Conversão Montgomery
// ============================================================================

func TestToFromMontgomeryRoundtrip(t *testing.T) {
	values := [][64]byte{{}, {}, {}}
	values[1][0] = 1
	values[2][0] = 5

	for i, v := range values {
		m := toMontgomery(v)
		back := fromMontgomery(&m)
		if back != v {
			t.Fatalf("roundtrip failed for value %d:\n  got:  %x\n  want: %x", i, back, v)
		}
	}
}

func TestMontgomeryOne(t *testing.T) {
	var oneB [64]uint8
	oneB[0] = 1
	m := toMontgomery(oneB)
	back := fromMontgomery(&m)
	if back[0] != 1 {
		t.Fatalf("fromMontgomery(toMontgomery(1)) != 1: %x", back)
	}
}

// ============================================================================
// Operações de campo
// ============================================================================

func TestFieldAddSub(t *testing.T) {
	var aB, bB [64]uint8
	aB[0] = 7
	bB[0] = 3
	aM := toMontgomery(aB)
	bM := toMontgomery(bB)

	sum := montAdd(&aM, &bM)
	sumB := fromMontgomery(&sum)
	if sumB[0] != 10 {
		t.Fatalf("7 + 3 = %d, want 10", sumB[0])
	}

	diff := montSub(&aM, &bM)
	diffB := fromMontgomery(&diff)
	if diffB[0] != 4 {
		t.Fatalf("7 - 3 = %d, want 4", diffB[0])
	}
}

func TestFieldMul(t *testing.T) {
	var aB, bB [64]uint8
	aB[63] = 7
	bB[63] = 3

	aM := toMontgomery(aB)
	bM := toMontgomery(bB)

	prod := montMul(&aM, &bM)
	prodB := fromMontgomery(&prod)

	if prodB[63] != 21 {
		t.Fatalf("7 * 3 = %d, want 21", prodB[63])
	}
}

func TestFieldSqr(t *testing.T) {
	var aB [64]uint8
	aB[63] = 7

	aM := toMontgomery(aB)
	sq := montSqr(&aM)
	sqB := fromMontgomery(&sq)

	if sqB[63] != 49 {
		t.Fatalf("7^2 = %d, want 49", sqB[63])
	}
}

// ============================================================================
// Inversão e raiz quadrada
// ============================================================================

func TestFieldInv(t *testing.T) {
	var aB [64]uint8
	aB[63] = 7

	aM := toMontgomery(aB)
	inv := montInv(&aM)
	prod := montMul(&aM, &inv)
	prodB := fromMontgomery(&prod)

	var want [64]byte
	want[63] = 1

	if prodB != want {
		t.Fatalf("7 * inv(7) = %x, want 1", prodB)
	}
}

func TestFieldSqrt(t *testing.T) {
	var aB [64]uint8
	aB[63] = 4

	aM := toMontgomery(aB)
	r, ok := montSqrt(&aM)
	if !ok {
		t.Fatal("sqrt(4) failed")
	}

	sq := montSqr(&r)
	sqB := fromMontgomery(&sq)

	if sqB != [64]byte{63: 4} {
		t.Fatalf("sqrt(4)^2 = %x, want 4", sqB)
	}
}

func TestFieldSqrtNonResidue(t *testing.T) {
	var aB [64]uint8
	aB[63] = 3

	aM := toMontgomery(aB)
	r, ok := montSqrt(&aM)

	if ok {
		sq := montSqr(&r)
		sqB := fromMontgomery(&sq)

		if sqB != aB {
			t.Fatalf("sqrt(3)^2 = %x, want 3", sqB)
		}
	}
}

// ============================================================================
// Escada de Montgomery
// ============================================================================

func TestLadderD1(t *testing.T) {
	var d [64]byte
	d[63] = 1

	priv := &PrivateKey{D: d, Curve: M511()}
	pub := priv.Public()

	if pub.X != M511().Gx {
		t.Fatalf("D=1 pub.X = %x, want generator X = %x",
			pub.X, M511().Gx)
	}
}

func TestLadderD2(t *testing.T) {
	var d [64]byte
	d[0] = 2
	priv := &PrivateKey{D: d, Curve: M511()}
	pub := priv.Public()
	if !M511().IsOnCurve(pub.X) {
		t.Fatal("D=2 pub.X not on curve")
	}
}

// ============================================================================
// Geração de chaves
// ============================================================================

func TestGenerateKey(t *testing.T) {
	priv, pub, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if priv == nil || pub == nil {
		t.Fatal("GenerateKey returned nil")
	}
	if bytesIsZero(priv.D) {
		t.Fatal("private scalar is zero")
	}
	if !bytesLess(priv.D, M511().Order) {
		t.Fatal("private scalar >= order")
	}
	if !M511().IsOnCurve(pub.X) {
		t.Fatal("public key not on curve")
	}
}

func TestPublicDeterministic(t *testing.T) {
	priv, pub1, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub2 := priv.Public()
	if !pub1.Equal(pub2) {
		t.Fatal("Public() not deterministic")
	}
}

func TestGenerateKeyWithReader(t *testing.T) {
	seed := make([]byte, 64)
	seed[0] = 5
	r := bytes.NewReader(seed)
	priv, _, err := GenerateKeyWithReader(r)
	if err != nil {
		t.Fatal(err)
	}
	want := [64]byte(seed)
	if priv.D != want {
		t.Fatalf("GenerateKeyWithReader D mismatch:\n  got:  %x\n  want: %x", priv.D, want)
	}
}

// ============================================================================
// ECDH
// ============================================================================

func TestECDHSymmetry(t *testing.T) {
	privA, pubA, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	privB, pubB, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	sharedA, err := privA.ECDH(pubB)
	if err != nil {
		t.Fatalf("ECDH A->B: %v", err)
	}
	sharedB, err := privB.ECDH(pubA)
	if err != nil {
		t.Fatalf("ECDH B->A: %v", err)
	}
	if sharedA != sharedB {
		t.Fatalf("ECDH mismatch:\n  A: %x\n  B: %x", sharedA, sharedB)
	}
}

func TestECDHSelf(t *testing.T) {
	priv, pub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		t.Fatalf("ECDH self: %v", err)
	}
	if bytesIsZero(shared) {
		t.Fatal("shared secret is zero")
	}
}

func TestECDHInvalidPublic(t *testing.T) {
	priv, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var badX [64]byte
	for i := range badX {
		badX[i] = 0xFF
	}
	badPub := &PublicKey{Point: Point{X: badX}, Curve: M511()}
	if _, err := priv.ECDH(badPub); err == nil {
		t.Fatal("ECDH accepted X >= P")
	}
}

// ============================================================================
// Serialização
// ============================================================================

func TestMarshalRoundtrip(t *testing.T) {
	_, pub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	data := pub.Marshal()
	if len(data) != 64 {
		t.Fatalf("Marshal length = %d, want 64", len(data))
	}
	pub2, err := UnmarshalPublicKey(data)
	if err != nil {
		t.Fatalf("UnmarshalPublicKey: %v", err)
	}
	if !pub.Equal(pub2) {
		t.Fatal("UnmarshalPublicKey roundtrip mismatch")
	}
}

func TestMarshalPrivateRoundtrip(t *testing.T) {
	priv, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	data := priv.MarshalPrivateKey()
	if len(data) != 64 {
		t.Fatalf("MarshalPrivateKey length = %d, want 64", len(data))
	}
	priv2, err := UnmarshalPrivateKey(data)
	if err != nil {
		t.Fatalf("UnmarshalPrivateKey: %v", err)
	}
	if priv.D != priv2.D {
		t.Fatal("UnmarshalPrivateKey roundtrip mismatch")
	}
}

func TestHex(t *testing.T) {
	_, pub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	h := pub.Hex()
	if len(h) != 128 {
		t.Fatalf("Hex length = %d, want 128", len(h))
	}
	if _, err := hex.DecodeString(h); err != nil {
		t.Fatalf("Hex not valid hex: %v", err)
	}
}

func TestEqual(t *testing.T) {
	_, pub1, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	_, pub2, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if pub1.Equal(pub2) {
		t.Fatal("distinct keys reported equal")
	}
	if !pub1.Equal(pub1) {
		t.Fatal("key not equal to itself")
	}
}

// ============================================================================
// Subgrupo
// ============================================================================

func TestIsInSubgroup(t *testing.T) {
	_, pub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if !M511().IsInSubgroup(pub.X) {
		t.Fatal("public key not in subgroup")
	}
}

// ============================================================================
// Recuperação de Y
// ============================================================================

func TestRecoverY(t *testing.T) {
	_, pub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	y, ok := M511().recoverY(pub.X)
	if !ok {
		t.Fatal("recoverY failed")
	}
	if y != pub.Y {
		t.Fatalf("recoverY mismatch:\n  got:  %x\n  want: %x", y, pub.Y)
	}
}

// ============================================================================
// PKCS#8 e PKIX
// ============================================================================

func TestPKCS8Roundtrip(t *testing.T) {
	priv, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	der, err := priv.MarshalPKCS8PrivateKey()
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	priv2, err := ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatalf("ParsePKCS8PrivateKey: %v", err)
	}
	if priv.D != priv2.D {
		t.Fatal("PKCS#8 roundtrip mismatch")
	}
}

func TestPKIXRoundtrip(t *testing.T) {
	_, pub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	der, err := pub.MarshalPKIXPublicKey()
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	pub2, err := ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatalf("ParsePKIXPublicKey: %v", err)
	}
	if !pub.Equal(pub2) {
		t.Fatal("PKIX roundtrip mismatch")
	}
}

func TestPKCS8OID(t *testing.T) {
	priv, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	der, err := priv.MarshalPKCS8PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	// OID 1.3.6.1.4.1.99999.1.1: 2b 06 01 04 01 86 8d 1f 01 01
	oidDer := []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8d, 0x1f, 0x01, 0x01}
	if !bytes.Contains(der, oidDer) {
		t.Fatalf("OID not found in PKCS#8 DER: %x", der)
	}
}

// ============================================================================
// Casos de erro
// ============================================================================

func TestZeroScalarRejected(t *testing.T) {
	var zero [64]byte
	_, err := UnmarshalPrivateKey(zero[:])
	if err == nil {
		t.Fatal("UnmarshalPrivateKey accepted zero scalar")
	}
}

func TestOrderScalarRejected(t *testing.T) {
	_, err := UnmarshalPrivateKey(orderBytes[:])
	if err == nil {
		t.Fatal("UnmarshalPrivateKey accepted order scalar")
	}
}

func TestInvalidLengthRejected(t *testing.T) {
	if _, err := UnmarshalPublicKey([]byte{1, 2, 3}); err == nil {
		t.Fatal("UnmarshalPublicKey accepted short data")
	}
	if _, err := UnmarshalPrivateKey([]byte{1, 2, 3}); err == nil {
		t.Fatal("UnmarshalPrivateKey accepted short data")
	}
}

// ============================================================================
// Benchmark
// ============================================================================

func BenchmarkECDH(b *testing.B) {
	privA, _, _ := GenerateKey()
	_, pubB, _ := GenerateKey()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = privA.ECDH(pubB)
	}
}

func BenchmarkGenerateKey(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_, _, err := GenerateKeyWithReader(rand.Reader)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPublicKey(b *testing.B) {
	var d [64]byte
	d[0] = 1
	priv := &PrivateKey{D: d, Curve: M511()}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = priv.Public()
	}
}

func TestMulSimple(t *testing.T) {
	var aB, bB [64]uint8
	aB[63] = 7
	bB[63] = 3
	aM := toMontgomery(aB)
	bM := toMontgomery(bB)
	t.Logf("aM = %x", aM)
	t.Logf("bM = %x", bM)
	prod := montMul(&aM, &bM)
	prodB := fromMontgomery(&prod)
	t.Logf("7 * 3 = %x", prodB)
	t.Logf("7 * 3 (last byte) = %d", prodB[63])
}

func TestMulOneOne(t *testing.T) {
	var one m511MontgomeryDomainFieldElement
	one[0] = 1
	result := montMul(&one, &one)
	t.Logf("1 * 1 = %x", result)
	t.Logf("fromMontgomery(1 * 1) = %x", fromMontgomery(&result))
}

func TestMulOneOne2(t *testing.T) {
	var one m511MontgomeryDomainFieldElement
	one[0] = 1
	result := montMul(&one, &one)
	t.Logf("1 * 1 = %x", result)
	t.Logf("fromMontgomery(1 * 1) = %x", fromMontgomery(&result))
}

func TestDebugOneMont(t *testing.T) {
	t.Logf("m511OneMont = %x", m511OneMont)
	t.Logf("fromMontgomery(m511OneMont) = %x", fromMontgomery(&m511OneMont))

	p := new(big.Int).SetBytes(pBytes[:])
	r := new(big.Int).Lsh(big.NewInt(1), 512)
	r.Mod(r, p)
	t.Logf("R mod p = %x", r.Bytes())
}

func TestDebugR2Mont(t *testing.T) {
	t.Logf("m511R2Mont = %x", m511R2Mont)
	t.Logf("fromMontgomery(m511R2Mont) = %x", fromMontgomery(&m511R2Mont))
}

func TestMulR2(t *testing.T) {
	var oneMont m511MontgomeryDomainFieldElement
	oneMont[0] = 1
	result := montMul(&oneMont, &m511R2Mont)
	t.Logf("1 * R² = %x", result)
	t.Logf("fromMontgomery(1 * R²) = %x", fromMontgomery(&result))

	p := new(big.Int).SetBytes(pBytes[:])
	r := new(big.Int).Lsh(big.NewInt(1), 512)
	r.Mod(r, p)
	t.Logf("R mod p = %x", r.Bytes())
}

func TestMulSimple3(t *testing.T) {
	// m511Mul(R, R) deve ser R (1 em Montgomery)
	result := montMul(&m511OneMont, &m511OneMont)
	t.Logf("R * R = %x", result)
	t.Logf("fromMontgomery(R * R) = %x", fromMontgomery(&result))
}

func TestDebugFromBytes(t *testing.T) {
	var oneB [64]uint8
	oneB[63] = 1
	var x [8]uint64
	m511FromBytes(&x, &oneB)
	t.Logf("m511FromBytes(00...01) = %x", x)

	var oneLE [64]uint8
	oneLE[0] = 1
	var y [8]uint64
	m511FromBytes(&y, &oneLE)
	t.Logf("m511FromBytes(01 00...00) = %x", y)
}

func TestMulKnown(t *testing.T) {
	var a, b m511MontgomeryDomainFieldElement
	a[0] = 2
	b[0] = 3
	result := montMul(&a, &b)
	t.Logf("2 * 3 = %x", result)
	t.Logf("fromMontgomery(2 * 3) = %x", fromMontgomery(&result))
}

func TestECDHRejectsSmallSubgroup(t *testing.T) {
	// Pontos de ordem 2, 4, 8 na curva M-511
	// (ex.: x = 0 é o ponto de ordem 2; x = ±1 são ordem 4; etc.)
	curve := M511()
	priv, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	// x = 0 → ponto de ordem 2 (y = 0)
	var xZero [64]byte
	pub := &PublicKey{Point: Point{X: xZero, Y: xZero}, Curve: curve}
	if _, err := priv.ECDH(pub); err == nil {
		t.Error("ECDH accepted a small-subgroup point (x = 0)")
	}

	// x = 1 → ponto de ordem 4 (verificar)
	var xOne [64]byte
	xOne[63] = 1
	if curve.IsOnCurve(xOne) {
		pub := &PublicKey{Point: Point{X: xOne, Y: xOne}, Curve: curve}
		if _, err := priv.ECDH(pub); err == nil {
			t.Error("ECDH accepted a small-subgroup point (x = 1)")
		}
	}
}
