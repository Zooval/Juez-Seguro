package main

import (
	"context"
	"log"
	"time"

	"juezseguro/core/internal/contracts"
	"juezseguro/core/internal/crypto"
	"juezseguro/core/internal/domain"
	"juezseguro/core/internal/persistencia"
)

// procesarFalloValidado genera el evento de auditoría aislado de un fallo
// recibido de `fallos.validados` (SEC-18). El evento contiene la marca de tiempo,
// el hash del documento y el resultado de la validación (ACEPTADA: el sobre llega
// por el asunto de validados, ya verificado por el ms-validador), más la
// referencia pseudónima VERIFICABLE del emisor (SEC-19) —nunca su identidad real—.
//
// Si el sobre adjunta la identidad cifrada hacia la clave de umbral de auditoría
// (`cifrado_identidad`), el pseudónimo se ancla a ella (verificable y solo
// reversible por el quórum k-de-n) y el criptograma se conserva para esa eventual
// revelación autorizada. El backend jamás lo descifra.
//
// Es idempotente: un sobre ilegible o estructuralmente inválido se descarta
// confirmándolo (devuelve nil, no es reintentable); solo un fallo transitorio al
// escribir en la base devuelve error para que JetStream redentregue el mensaje.
func procesarFalloValidado(ctx context.Context, datos []byte, repo persistencia.RepositorioAuditoria) error {
	sobre, err := contracts.DeserializarSobreFallo(datos)
	if err != nil {
		log.Printf("ms-auditoria: sobre validado ilegible, descartado: %v", err)
		return nil
	}

	// Marca de tiempo confiable: el sello inmutable embebido en el UUIDv7 del
	// fallo (SEC-23), no el reloj de este servidor. Si por algún motivo no se
	// pudiera extraer, se recurre al reloj como respaldo.
	ocurrido, err := persistencia.TimestampDeUUIDv7(sobre.Nonce)
	if err != nil {
		ocurrido = time.Now().UTC()
	}

	// Solo se conserva la identidad cifrada si viene estructuralmente bien formada
	// (al menos C1||nonce); un blob más corto se ignora (se trata como ausente).
	var cifradoIdentidad []byte
	if len(sobre.CifradoIdentidad) >= domain.TamanoMinimoCifradoIdentidad {
		cifradoIdentidad = sobre.CifradoIdentidad
	}

	registro := domain.RegistroAuditoria{
		OcurridoEn:       ocurrido,
		HashDocumento:    crypto.HashDocumento(sobre.DocumentoCifrado),
		Resultado:        domain.ValidacionAceptada,
		PseudonimoEmisor: domain.PseudonimoVerificable(cifradoIdentidad, sobre.ClavePublicaTribunal),
		CifradoIdentidad: cifradoIdentidad,
	}
	if err := registro.Validar(); err != nil {
		log.Printf("ms-auditoria: evento inválido para %q (%s), descartado", sobre.Nonce, err)
		return nil
	}

	if err := repo.Registrar(ctx, sobre.Nonce, registro); err != nil {
		return err // transitorio: redentrega
	}
	log.Printf("ms-auditoria: evento de auditoría registrado para el fallo %q", sobre.Nonce)
	return nil
}
