package main

import (
	"context"
	"log"

	"juezseguro/core/internal/contracts"
	"juezseguro/core/internal/domain"
	"juezseguro/core/internal/persistencia"
)

// procesarFalloValidado persiste en el ledger un fallo recibido de
// `fallos.validados`. Es idempotente: si el fallo ya existe (redentrega de un
// mensaje ya procesado), se confirma sin error; un fallo transitorio de la base
// devuelve error para que JetStream lo redentregue.
func procesarFalloValidado(ctx context.Context, datos []byte, repo persistencia.RepositorioFallos) error {
	sobre, err := contracts.DeserializarSobreFallo(datos)
	if err != nil {
		log.Printf("ms-persistencia: sobre validado ilegible, descartado: %v", err)
		return nil
	}
	fallo := domain.Fallo{
		ID:               sobre.Nonce,
		DocumentoCifrado: sobre.DocumentoCifrado,
		PruebaFirmaGrupo: sobre.FirmaGrupo,
	}
	if err := repo.Guardar(ctx, fallo); err != nil {
		// ¿ya estaba persistido? entonces es una redentrega: confirmar sin error.
		if _, e := repo.ObtenerPorID(ctx, fallo.ID); e == nil {
			log.Printf("ms-persistencia: fallo %q ya estaba; confirmado", fallo.ID)
			return nil
		}
		return err // transitorio: redentrega
	}
	log.Printf("ms-persistencia: fallo %q almacenado en el ledger", fallo.ID)
	return nil
}
