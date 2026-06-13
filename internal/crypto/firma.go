package crypto

import "encoding/json"

// VerificadorFirmaGrupo abstrae la verificación de la firma de grupo de umbral.
//
// La implementación concreta vive en el microservicio validador (dominio de
// Joel) usando drand/kyber; el resto del sistema depende únicamente de esta
// interfaz (regla §7.4) y jamás implementa la matemática a mano (regla §7.2).
type VerificadorFirmaGrupo interface {
	// Verificar comprueba que `firma` es una firma de grupo válida sobre
	// `mensaje` respecto a la clave pública del tribunal. Devuelve nil si la
	// firma es válida, o un error describiendo por qué la verificación falló.
	// Las implementaciones deben operar en tiempo constante (regla §7.3).
	Verificar(mensaje, firma, clavePublicaTribunal []byte) error
}

// SerializarCanonico produce una representación JSON determinista de v, apta
// para hashing e insumo de la verificación de firmas. encoding/json emite los
// campos de un struct en orden de declaración y ordena las claves de los mapas,
// por lo que la salida es estable entre ejecuciones y plataformas.
func SerializarCanonico(v any) ([]byte, error) {
	return json.Marshal(v)
}
