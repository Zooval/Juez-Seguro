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
