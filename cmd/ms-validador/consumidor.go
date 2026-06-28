package main

import (
	"log"
	"time"

	"juezseguro/core/internal/contracts"
	"juezseguro/core/internal/crypto"
	"juezseguro/core/internal/suspension"
)

// procesarFalloEntrante valida un sobre recibido de `fallos.entrada`. Si es
// legítimo (estructura, ventana anti-replay y firma de grupo), lo reenvía ya
// validado mediante `reenviar`. Un sobre inválido se descarta confirmándolo
// (devuelve nil: no es reintentable); solo un fallo transitorio del reenvío
// devuelve error para que JetStream redentregue el mensaje.
func procesarFalloEntrante(datos []byte, verificador crypto.VerificadorFirmaGrupo, claveTribunal []byte, suspendidos suspension.Registro, reenviar func([]byte) error) error {
	sobre, err := contracts.DeserializarSobreFallo(datos)
	if err != nil {
		log.Printf("ms-validador: sobre ilegible, descartado: %v", err)
		return nil
	}
	if err := sobre.Validar(time.Now()); err != nil {
		log.Printf("ms-validador: sobre %q inválido (%s), descartado", sobre.Nonce, err)
		return nil
	}
	if err := verificador.Verificar(sobre.DocumentoCifrado, sobre.FirmaGrupo, claveTribunal); err != nil {
		log.Printf("ms-validador: firma inválida para %q, descartado", sobre.Nonce)
		return nil
	}
	// SEC-07: aunque la firma sea válida, un firmante suspendido se rechaza.
	if suspendidos != nil && suspendidos.EstaSuspendida(sobre.ClavePublicaTribunal) {
		log.Printf("ms-validador: firmante suspendido para %q, descartado", sobre.Nonce)
		return nil
	}
	log.Printf("ms-validador: fallo %q válido; reenviado a persistencia", sobre.Nonce)
	return reenviar(datos)
}
