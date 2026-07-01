package persistencia

import (
	"context"

	"juezseguro/core/internal/crypto"
)

// Discrepancia describe un fallo cuyo documento almacenado ya NO produce el hash
// que se registró al escribirlo: evidencia de manipulación en reposo (SEC-22).
// Un DBA que altere solo los bytes del documento (sin tocar el hash) no rompe la
// cadena del ledger —que se encadena por hash, no por contenido (SEC-24)—, pero
// sí queda expuesto aquí.
type Discrepancia struct {
	ID              string
	HashOriginal    [32]byte // el hash almacenado al escribir el fallo
	HashRecalculado [32]byte // SHA-256 del documento tal como está hoy
}

// ReporteIntegridad resume una verificación periódica de integridad (SEC-22):
// cuántos fallos se revisaron, cuáles están comprometidos (hash del documento
// distinto del original) y si la cadena del ledger sigue íntegra (SEC-24).
type ReporteIntegridad struct {
	Revisados     int
	Comprometidos []Discrepancia
	CadenaIntegra bool
}

// Integro indica que no se halló ninguna anomalía: ni documentos comprometidos ni
// ruptura de la cadena.
func (r ReporteIntegridad) Integro() bool {
	return len(r.Comprometidos) == 0 && r.CadenaIntegra
}

// VerificarIntegridad recalcula el hash de cada documento almacenado y lo
// contrasta con el original (SEC-22), y además comprueba la continuidad de la
// cadena (SEC-24). Recorre el ledger en orden de posición.
func (r *RepositorioMemoria) VerificarIntegridad(_ context.Context) (ReporteIntegridad, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	rep := ReporteIntegridad{CadenaIntegra: true}
	bloques := make([]BloqueLedger, 0, len(r.orden))
	for _, id := range r.orden {
		f := r.fallos[id]
		rep.Revisados++
		if actual := crypto.HashDocumento(f.DocumentoCifrado); actual != f.HashDocumento {
			rep.Comprometidos = append(rep.Comprometidos, Discrepancia{
				ID:              f.ID,
				HashOriginal:    f.HashDocumento,
				HashRecalculado: actual,
			})
		}
		bloques = append(bloques, BloqueLedger{
			Posicion:      f.Posicion,
			HashDocumento: f.HashDocumento,
			KeyImage:      f.PruebaFirmaGrupo,
			HashAnterior:  f.HashAnterior,
			HashBloque:    f.HashBloque,
		})
	}
	if err := VerificarCadena(bloques); err != nil {
		rep.CadenaIntegra = false
	}
	return rep, nil
}
