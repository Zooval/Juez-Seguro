package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

func TestVerificadorEd25519FirmaValida(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generando clave: %v", err)
	}
	mensaje := []byte("fallo judicial 042/2026")
	firma := ed25519.Sign(priv, mensaje)

	if err := (VerificadorEd25519{}).Verificar(mensaje, firma, pub); err != nil {
		t.Fatalf("una firma válida no debería rechazarse: %v", err)
	}
}

func TestVerificadorEd25519Rechazos(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	otraPub, _, _ := ed25519.GenerateKey(rand.Reader)
	mensaje := []byte("fallo judicial 042/2026")
	firma := ed25519.Sign(priv, mensaje)
	v := VerificadorEd25519{}

	casos := []struct {
		nombre  string
		mensaje []byte
		firma   []byte
		clave   []byte
		esperar error
	}{
		{"mensaje alterado", []byte("fallo judicial 043/2026"), firma, pub, ErrFirmaInvalida},
		{"firma alterada", mensaje, conPrimerByteVolteado(firma), pub, ErrFirmaInvalida},
		{"clave equivocada", mensaje, firma, otraPub, ErrFirmaInvalida},
		{"clave de tamaño inválido", mensaje, firma, pub[:31], ErrClavePublicaTamano},
		{"firma de tamaño inválido", mensaje, firma[:63], pub, ErrFirmaTamano},
	}

	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			if err := v.Verificar(c.mensaje, c.firma, c.clave); !errors.Is(err, c.esperar) {
				t.Fatalf("Verificar() = %v; se esperaba %v", err, c.esperar)
			}
		})
	}
}

func conPrimerByteVolteado(datos []byte) []byte {
	copia := make([]byte, len(datos))
	copy(copia, datos)
	copia[0] ^= 0xFF
	return copia
}
