
package m511_test

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"math/rand"
	"testing"

	original "github.com/pedroalbanese/edgetk/m511"
	fiat "github.com/pedroalbanese/edgetk/m511/fiat"
)

func bigTo64(v *big.Int) [64]byte {
	var out [64]byte
	if v == nil || v.Sign() < 0 || v.BitLen() > 512 {
		panic("bigTo64: valor fora do intervalo")
	}
	b := v.Bytes()
	copy(out[64-len(b):], b)
	return out
}

func bytesToBig(v [64]byte) *big.Int {
	return new(big.Int).SetBytes(v[:])
}

func mustHex(t *testing.T, b []byte) string {
	t.Helper()
	return hex.EncodeToString(b)
}

func originalPrivate(d *big.Int) *original.PrivateKey {
	return &original.PrivateKey{
		D:     new(big.Int).Set(d),
		Curve: original.M511(),
	}
}

func fiatPrivate(d *big.Int) *fiat.PrivateKey {
	return &fiat.PrivateKey{
		D:     bigTo64(d),
		Curve: fiat.M511(),
	}
}

func testScalars(t *testing.T) []*big.Int {
	t.Helper()

	n := new(big.Int).Set(original.M511().Order)
	nMinus1 := new(big.Int).Sub(new(big.Int).Set(n), big.NewInt(1))

	values := []*big.Int{
		big.NewInt(1),
		big.NewInt(2),
		big.NewInt(3),
		big.NewInt(4),
		big.NewInt(5),
		big.NewInt(7),
		big.NewInt(8),
		big.NewInt(9),
		big.NewInt(16),
		big.NewInt(255),
		big.NewInt(256),
		big.NewInt(257),
		big.NewInt(65535),
		nMinus1,
	}

	// Valores aleatórios reproduzíveis.
	rng := rand.New(rand.NewSource(511))

	for i := 0; i < 32; i++ {
		d := new(big.Int).Rand(rng, n)
		if d.Sign() == 0 {
			d.SetInt64(1)
		}
		values = append(values, d)
	}

	return values
}

func TestCompatParameters(t *testing.T) {
	a := original.M511()
	b := fiat.M511()

	if a.Name != b.Name {
		t.Fatalf("Name diferente: original=%q fiat=%q", a.Name, b.Name)
	}

	if a.BitSize != b.BitSize {
		t.Fatalf("BitSize diferente: original=%d fiat=%d", a.BitSize, b.BitSize)
	}

	checks := []struct {
		name string
		a    *big.Int
		b    [64]byte
	}{
		{"P", a.P, b.P},
		{"A", a.A, b.A},
		{"Order", a.Order, b.Order},
		{"Cofactor", a.Cofactor, b.Cofactor},
		{"Gx", a.Gx, b.Gx},
	}

	for _, c := range checks {
		if !bytes.Equal(c.a.Bytes(), new(big.Int).SetBytes(c.b[:]).Bytes()) {
			t.Errorf("%s diferente:\noriginal=%X\nfiat=%X",
				c.name, c.a, c.b)
		}
	}
}

func TestCompatMontgomeryLadder(t *testing.T) {
	curve := original.M511()

	xValues := []*big.Int{
		big.NewInt(5),
		big.NewInt(1),
		big.NewInt(2),
		big.NewInt(3),
	}

	scalars := testScalars(t)

	for _, x := range xValues {
		for _, k := range scalars {
			xCopy := new(big.Int).Set(x)
			kCopy := new(big.Int).Set(k)

			gotOriginal := original.MontgomeryLadder(
				curve, xCopy, kCopy,
			)

			gotFiat := fiat.MontgomeryLadder(
				fiat.M511(),
				bigTo64(x),
				bigTo64(k),
			)

			if gotOriginal.Cmp(bytesToBig(gotFiat)) != 0 {
				t.Errorf(
					"Ladder diferente para X=%X K=%X:\noriginal=%X\nfiat=%X",
					x, k, gotOriginal, gotFiat,
				)
			}
		}
	}
}

func TestCompatPublicKey(t *testing.T) {
	for _, d := range testScalars(t) {
		a := originalPrivate(d).Public()
		b := fiatPrivate(d).Public()

		if a.X.Cmp(bytesToBig(b.X)) != 0 {
			t.Errorf("Public X diferente para D=%X", d)
		}

		if a.Y.Cmp(bytesToBig(b.Y)) != 0 {
			t.Errorf("Public Y diferente para D=%X", d)
		}
	}
}

func TestCompatIsOnCurve(t *testing.T) {
	a := original.M511()
	b := fiat.M511()

	points := []*big.Int{
		big.NewInt(0),
		big.NewInt(1),
		big.NewInt(2),
		big.NewInt(3),
		big.NewInt(4),
		big.NewInt(5),
		big.NewInt(6),
		big.NewInt(7),
		big.NewInt(8),
		big.NewInt(9),
		new(big.Int).Sub(a.P, big.NewInt(1)),
		new(big.Int).Set(a.P),
		new(big.Int).Add(a.P, big.NewInt(1)),
	}

	for _, x := range points {
		gotA := a.IsOnCurve(new(big.Int).Set(x))
		gotB := b.IsOnCurve(bigTo64(x))

		if gotA != gotB {
			t.Errorf("IsOnCurve diferente para X=%X: original=%v fiat=%v",
				x, gotA, gotB)
		}
	}
}

func TestCompatIsInSubgroup(t *testing.T) {
	a := original.M511()
	b := fiat.M511()

	for _, d := range testScalars(t) {
		pubA := originalPrivate(d).Public()
		pubB := fiatPrivate(d).Public()

		gotA := a.IsInSubgroup(new(big.Int).Set(pubA.X))
		gotB := b.IsInSubgroup(pubB.X)

		if gotA != gotB {
			t.Errorf(
				"IsInSubgroup diferente para D=%X: original=%v fiat=%v",
				d, gotA, gotB,
			)
		}
	}
}

func TestCompatECDH(t *testing.T) {
	scalars := testScalars(t)

	for i := 0; i < len(scalars)-1; i++ {
		d1 := scalars[i]
		d2 := scalars[i+1]

		privA := originalPrivate(d1)
		privB := originalPrivate(d2)

		privFA := fiatPrivate(d1)
		privFB := fiatPrivate(d2)

		pubA := privA.Public()
		pubB := privB.Public()

		pubFA := privFA.Public()
		pubFB := privFB.Public()

		secretA, err := privA.ECDH(pubB)
		if err != nil {
			t.Fatalf("ECDH original: %v", err)
		}

		secretFA, err := privFA.ECDH(pubFB)
		if err != nil {
			t.Fatalf("ECDH Fiat: %v", err)
		}

		if !bytes.Equal(secretA, secretFA[:]) {
			t.Errorf("ECDH diferente para D1=%X D2=%X", d1, d2)
		}

		secretB, err := privB.ECDH(pubA)
		if err != nil {
			t.Fatalf("ECDH original reverso: %v", err)
		}

		secretFB, err := privFB.ECDH(pubFA)
		if err != nil {
			t.Fatalf("ECDH Fiat reverso: %v", err)
		}

		if !bytes.Equal(secretB, secretFB[:]) {
			t.Errorf("ECDH reverso diferente para D1=%X D2=%X", d1, d2)
		}

		if !bytes.Equal(secretA, secretB) {
			t.Errorf("ECDH original não é simétrico")
		}

		if secretFA != secretFB {
			t.Errorf("ECDH Fiat não é simétrico")
		}
	}
}

func TestCompatPublicSerialization(t *testing.T) {
	for _, d := range testScalars(t) {
		pubA := originalPrivate(d).Public()
		pubB := fiatPrivate(d).Public()

		encodedA := pubA.Marshal()
		encodedB := pubB.Marshal()

		if !bytes.Equal(encodedA, encodedB) {
			t.Errorf("Marshal público diferente para D=%X", d)
		}

		decodedA, err := original.UnmarshalPublicKey(encodedB)
		if err != nil {
			t.Fatalf("Original não conseguiu ler chave Fiat: %v", err)
		}

		decodedB, err := fiat.UnmarshalPublicKey(encodedA)
		if err != nil {
			t.Fatalf("Fiat não conseguiu ler chave original: %v", err)
		}

		if decodedA.X.Cmp(pubA.X) != 0 {
			t.Errorf("X diferente após parsing original")
		}

		if decodedB.X != pubB.X {
			t.Errorf("X diferente após parsing Fiat")
		}
	}
}

func TestCompatPrivateSerialization(t *testing.T) {
	for _, d := range testScalars(t) {
		privA := originalPrivate(d)
		privB := fiatPrivate(d)

		encodedA := privA.MarshalPrivateKey()
		encodedB := privB.MarshalPrivateKey()

		if !bytes.Equal(encodedA, encodedB) {
			t.Errorf("Marshal privado diferente para D=%X", d)
		}

		decodedA, err := original.UnmarshalPrivateKey(encodedB)
		if err != nil {
			t.Fatalf("Original não conseguiu ler chave privada Fiat: %v", err)
		}

		decodedB, err := fiat.UnmarshalPrivateKey(encodedA)
		if err != nil {
			t.Fatalf("Fiat não conseguiu ler chave privada original: %v", err)
		}

		if decodedA.D.Cmp(d) != 0 {
			t.Errorf("D diferente após parsing original")
		}

		if decodedB.D != bigTo64(d) {
			t.Errorf("D diferente após parsing Fiat")
		}
	}
}

func TestCompatPKCS8(t *testing.T) {
	for _, d := range testScalars(t) {
		privA := originalPrivate(d)
		privB := fiatPrivate(d)

		derA, err := privA.MarshalPKCS8PrivateKey()
		if err != nil {
			t.Fatalf("PKCS8 original: %v", err)
		}

		derB, err := privB.MarshalPKCS8PrivateKey()
		if err != nil {
			t.Fatalf("PKCS8 Fiat: %v", err)
		}

		if !bytes.Equal(derA, derB) {
			t.Errorf("DER PKCS8 diferente para D=%X", d)
		}

		parsedA, err := original.ParsePKCS8PrivateKey(derB)
		if err != nil {
			t.Fatalf("Original não leu PKCS8 Fiat: %v", err)
		}

		parsedB, err := fiat.ParsePKCS8PrivateKey(derA)
		if err != nil {
			t.Fatalf("Fiat não leu PKCS8 original: %v", err)
		}

		if parsedA.D.Cmp(d) != 0 || parsedB.D != bigTo64(d) {
			t.Errorf("PKCS8 roundtrip diferente para D=%X", d)
		}
	}
}

func TestCompatPKIX(t *testing.T) {
	for _, d := range testScalars(t) {
		pubA := originalPrivate(d).Public()
		pubB := fiatPrivate(d).Public()

		derA, err := pubA.MarshalPKIXPublicKey()
		if err != nil {
			t.Fatalf("PKIX original: %v", err)
		}

		derB, err := pubB.MarshalPKIXPublicKey()
		if err != nil {
			t.Fatalf("PKIX Fiat: %v", err)
		}

		if !bytes.Equal(derA, derB) {
			t.Errorf("DER PKIX diferente para D=%X", d)
		}

		parsedA, err := original.ParsePKIXPublicKey(derB)
		if err != nil {
			t.Fatalf("Original não leu PKIX Fiat: %v", err)
		}

		parsedB, err := fiat.ParsePKIXPublicKey(derA)
		if err != nil {
			t.Fatalf("Fiat não leu PKIX original: %v", err)
		}

		if parsedA.X.Cmp(pubA.X) != 0 {
			t.Errorf("PKIX X diferente na implementação original")
		}

		if parsedB.X != pubB.X {
			t.Errorf("PKIX X diferente na implementação Fiat")
		}
	}
}

func TestCompatInvalidPrivateKeys(t *testing.T) {
	n := new(big.Int).Set(original.M511().Order)

	values := []*big.Int{
		big.NewInt(0),
		n,
		new(big.Int).Add(n, big.NewInt(1)),
		new(big.Int).Lsh(big.NewInt(1), 511),
	}

	for _, d := range values {
		data := bigTo64(d)

		_, errA := original.UnmarshalPrivateKey(data[:])
		_, errB := fiat.UnmarshalPrivateKey(data[:])

		if (errA == nil) != (errB == nil) {
			t.Errorf("Validação de chave privada diferente para D=%X", d)
		}
	}
}

func TestCompatInvalidPublicKeys(t *testing.T) {
	p := new(big.Int).Set(original.M511().P)

	values := []*big.Int{
		p,
		new(big.Int).Add(p, big.NewInt(1)),
		new(big.Int).Add(p, big.NewInt(2)),
		new(big.Int).Lsh(big.NewInt(1), 511),
	}

	for _, x := range values {
		data := bigTo64(x)

		_, errA := original.UnmarshalPublicKey(data[:])
		_, errB := fiat.UnmarshalPublicKey(data[:])

		if (errA == nil) != (errB == nil) {
			t.Errorf("Validação de chave pública diferente para X=%X", x)
		}
	}
}

func TestCompatInvalidLengths(t *testing.T) {
	lengths := []int{0, 1, 31, 32, 63, 65, 127, 128}

	for _, n := range lengths {
		data := make([]byte, n)

		_, errA := original.UnmarshalPublicKey(data)
		_, errB := fiat.UnmarshalPublicKey(data)

		if (errA == nil) != (errB == nil) {
			t.Errorf("UnmarshalPublicKey aceitações diferentes para len=%d", n)
		}

		_, errA = original.UnmarshalPrivateKey(data)
		_, errB = fiat.UnmarshalPrivateKey(data)

		if (errA == nil) != (errB == nil) {
			t.Errorf("UnmarshalPrivateKey aceitações diferentes para len=%d", n)
		}
	}
}

func TestCompatHex(t *testing.T) {
	for _, d := range testScalars(t) {
		pubA := originalPrivate(d).Public()
		pubB := fiatPrivate(d).Public()

		if pubA.Hex() != pubB.Hex() {
			t.Errorf("Hex diferente para D=%X", d)
		}

		if pubA.Hex() != mustHex(t, pubB.X[:]) {
			t.Errorf("Hex não corresponde à representação serializada")
		}
	}
}
