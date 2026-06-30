package domain

import (
	"errors"
	"testing"
	"time"
)

func hashNoCero() [32]byte {
	var h [32]byte
	h[0] = 0xAB
	return h
}

func TestRegistroAuditoriaValidar(t *testing.T) {
	base := RegistroAuditoria{
		OcurridoEn:       time.Unix(1700000000, 0).UTC(),
		HashDocumento:    hashNoCero(),
		Resultado:        ValidacionAceptada,
		PseudonimoEmisor: "magistrado-azul",
	}

	casos := []struct {
		nombre    string
		modificar func(r *RegistroAuditoria)
		esperar   error
	}{
		{nombre: "registro válido", modificar: func(*RegistroAuditoria) {}, esperar: nil},
		{nombre: "hash en cero", modificar: func(r *RegistroAuditoria) { r.HashDocumento = [32]byte{} }, esperar: ErrAuditoriaSinHash},
		{nombre: "sin pseudónimo", modificar: func(r *RegistroAuditoria) { r.PseudonimoEmisor = "" }, esperar: ErrAuditoriaSinPseudonimo},
	}

	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			r := base
			c.modificar(&r)
			if err := r.Validar(); !errors.Is(err, c.esperar) {
				t.Fatalf("Validar() = %v; se esperaba %v", err, c.esperar)
			}
		})
	}
}

func TestPseudonimoDesdeClave(t *testing.T) {
	clave := []byte{0x01, 0x02, 0x03, 0x04}

	// Determinista: la misma clave produce siempre el mismo pseudónimo.
	a := PseudonimoDesdeClave(clave)
	b := PseudonimoDesdeClave(clave)
	if a != b {
		t.Fatalf("el pseudónimo no es determinista: %q != %q", a, b)
	}

	// Verificable y no vacío, con el prefijo esperado.
	if a == "" {
		t.Fatal("el pseudónimo no debe ser vacío")
	}
	if got, want := a[:9], "tribunal-"; got != want {
		t.Fatalf("prefijo del pseudónimo = %q; se esperaba %q", got, want)
	}

	// No filtra la clave: claves distintas dan pseudónimos distintos.
	if PseudonimoDesdeClave([]byte{0x09, 0x09}) == a {
		t.Fatal("claves distintas no deberían colisionar en el pseudónimo")
	}
}

func TestRegistroAuditoriaResultadoDesconocido(t *testing.T) {
	r := RegistroAuditoria{
		OcurridoEn:       time.Now(),
		HashDocumento:    hashNoCero(),
		Resultado:        ResultadoValidacion("OTRO"),
		PseudonimoEmisor: "magistrado-azul",
	}
	if err := r.Validar(); err == nil {
		t.Fatal("se esperaba error por resultado de validación desconocido, se obtuvo nil")
	}
}
