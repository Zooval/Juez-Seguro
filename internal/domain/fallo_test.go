package domain

import (
	"errors"
	"testing"
)

func TestFalloValidar(t *testing.T) {
	casos := []struct {
		nombre  string
		fallo   Fallo
		esperar error
	}{
		{
			nombre:  "fallo válido",
			fallo:   Fallo{ID: "018f9b3e-0000-7000-8000-000000000000", DocumentoCifrado: []byte{0x01}, PruebaFirmaGrupo: []byte{0x02}},
			esperar: nil,
		},
		{
			nombre:  "sin identificador",
			fallo:   Fallo{DocumentoCifrado: []byte{0x01}, PruebaFirmaGrupo: []byte{0x02}},
			esperar: ErrIdentificadorVacio,
		},
		{
			nombre:  "documento vacío",
			fallo:   Fallo{ID: "x", PruebaFirmaGrupo: []byte{0x02}},
			esperar: ErrDocumentoVacio,
		},
		{
			nombre:  "prueba vacía",
			fallo:   Fallo{ID: "x", DocumentoCifrado: []byte{0x01}},
			esperar: ErrPruebaVacia,
		},
	}

	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			if err := c.fallo.Validar(); !errors.Is(err, c.esperar) {
				t.Fatalf("Validar() = %v; se esperaba %v", err, c.esperar)
			}
		})
	}
}
