package main

import (
	"context"
	"log"
	"time"

	"juezseguro/core/internal/persistencia"
)

// arrancarVerificacionIntegridad lanza la verificación periódica de integridad
// (SEC-22): cada `intervalo`, recalcula el hash de cada documento y lo contrasta
// con el original; si alguno difiere —o la cadena se rompe— emite una alerta
// inmediata. Un intervalo <= 0 la deshabilita (útil en pruebas). El bucle termina
// cuando `ctx` se cancela (apagado ordenado).
func arrancarVerificacionIntegridad(ctx context.Context, repo persistencia.RepositorioFallos, intervalo time.Duration) {
	if intervalo <= 0 {
		log.Println("ms-persistencia: verificación periódica de integridad deshabilitada")
		return
	}
	log.Printf("ms-persistencia: verificación de integridad cada %s", intervalo)
	go func() {
		t := time.NewTicker(intervalo)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				ejecutarVerificacionIntegridad(ctx, repo)
			}
		}
	}()
}

// ejecutarVerificacionIntegridad corre una pasada y registra el resultado. Cada
// fallo comprometido y la ruptura de la cadena se marcan con una alerta inmediata
// en el log (SEC-22); un colector de logs / SIEM la detecta al instante.
func ejecutarVerificacionIntegridad(ctx context.Context, repo persistencia.RepositorioFallos) persistencia.ReporteIntegridad {
	rep, err := repo.VerificarIntegridad(ctx)
	if err != nil {
		log.Printf("ms-persistencia: la verificación de integridad falló: %v", err)
		return rep
	}
	if rep.Integro() {
		log.Printf("ms-persistencia: integridad OK (%d fallos verificados)", rep.Revisados)
		return rep
	}
	if !rep.CadenaIntegra {
		log.Printf("ms-persistencia: SEC-22 ALERTA: la cadena del ledger está COMPROMETIDA")
	}
	for _, d := range rep.Comprometidos {
		log.Printf("ms-persistencia: SEC-22 ALERTA: fallo %q COMPROMETIDO (el documento no coincide con su hash original)", d.ID)
	}
	return rep
}
