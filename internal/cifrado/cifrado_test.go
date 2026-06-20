package cifrado

import (
	"bytes"
	"errors"
	"testing"
)

// claveDePrueba es una clave AES-256 fija para las pruebas.
func claveDePrueba() []byte {
	clave := make([]byte, TamanoClave)
	for i := range clave {
		clave[i] = byte(i + 1)
	}
	return clave
}

func TestRoundTrip(t *testing.T) {
	c, err := NuevoCifrador(claveDePrueba())
	if err != nil {
		t.Fatalf("construyendo cifrador: %v", err)
	}
	resolucion := []byte("RESOLUCIÓN 042/2026: ha lugar al recurso.")

	cifrado, err := c.Cifrar(resolucion)
	if err != nil {
		t.Fatalf("cifrando: %v", err)
	}
	plano, err := c.Descifrar(cifrado)
	if err != nil {
		t.Fatalf("descifrando: %v", err)
	}
	if !bytes.Equal(plano, resolucion) {
		t.Fatalf("round-trip alteró el contenido: %q", plano)
	}
}

// TestCifradoNoEsLegibleEnReposo es el corazón de SEC-25: el texto cifrado no
// contiene el texto plano (lo que vería un DBA o un respaldo).
func TestCifradoNoEsLegibleEnReposo(t *testing.T) {
	c, _ := NuevoCifrador(claveDePrueba())
	resolucion := []byte("dictamen confidencial del tribunal")

	cifrado, _ := c.Cifrar(resolucion)
	if bytes.Contains(cifrado, resolucion) {
		t.Fatal("el texto cifrado contiene el texto plano (viola SEC-25)")
	}
}

func TestNonceAleatorioPorOperacion(t *testing.T) {
	c, _ := NuevoCifrador(claveDePrueba())
	a, _ := c.Cifrar([]byte("mismo contenido"))
	b, _ := c.Cifrar([]byte("mismo contenido"))
	if bytes.Equal(a, b) {
		t.Fatal("cifrar el mismo texto dos veces no debería dar el mismo resultado")
	}
}

func TestDescifrarDetectaAlteracion(t *testing.T) {
	c, _ := NuevoCifrador(claveDePrueba())
	cifrado, _ := c.Cifrar([]byte("borrador del fallo"))
	cifrado[len(cifrado)-1] ^= 0xFF // altera el tag/ciphertext

	if _, err := c.Descifrar(cifrado); !errors.Is(err, ErrCifradoCorrupto) {
		t.Fatalf("se esperaba ErrCifradoCorrupto, se obtuvo %v", err)
	}
}

func TestClaveIncorrectaNoDescifra(t *testing.T) {
	emisor, _ := NuevoCifrador(claveDePrueba())
	cifrado, _ := emisor.Cifrar([]byte("resolución secreta"))

	otraClave := make([]byte, TamanoClave)
	otraClave[0] = 0xAA
	atacante, _ := NuevoCifrador(otraClave)

	if _, err := atacante.Descifrar(cifrado); !errors.Is(err, ErrCifradoCorrupto) {
		t.Fatalf("una clave distinta no debería descifrar; se obtuvo %v", err)
	}
}

func TestClaveDeTamanoInvalido(t *testing.T) {
	if _, err := NuevoCifrador(make([]byte, 16)); !errors.Is(err, ErrClaveInvalida) {
		t.Fatalf("se esperaba ErrClaveInvalida, se obtuvo %v", err)
	}
}

func TestDescifrarTextoTruncado(t *testing.T) {
	c, _ := NuevoCifrador(claveDePrueba())
	if _, err := c.Descifrar([]byte{0x01, 0x02}); !errors.Is(err, ErrCifradoCorrupto) {
		t.Fatalf("se esperaba ErrCifradoCorrupto, se obtuvo %v", err)
	}
}
