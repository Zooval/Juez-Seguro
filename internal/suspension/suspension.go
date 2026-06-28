// Package suspension implementa la lista de habilitaciones revocadas que el
// backend consulta para rechazar fallos firmados por una clave suspendida.
//
// SEC-07 — Rechazo criptográfico de firmantes suspendidos. Criterio:
//
//	Dado un usuario con rol de auditor, cuando intente emitir un fallo, entonces
//	el sistema debe impedir la operación (esto lo hace el RBAC del gateway,
//	SEC-01). Dado un juez suspendido, cuando intente firmar, entonces la
//	operación debe ser rechazada criptográficamente en el backend.
//
// Aquí va lo segundo: el validador, tras comprobar que la firma es
// criptográficamente válida, consulta este registro con la clave pública del
// firmante; si está suspendida, descarta el fallo aunque la firma sea correcta.
// Lógica pura (regla §7.4): sin I/O; el origen real (Padrón/BD) lo inyecta main.
package suspension

import (
	"encoding/hex"
	"sync"
)

// Registro responde si una clave pública (la del firmante de un sobre) está
// suspendida. La clave se identifica por sus bytes.
type Registro interface {
	EstaSuspendida(clavePublica []byte) bool
}

// EnMemoria es un registro de suspensiones en memoria, seguro para concurrencia.
// En producción se sustituye por el Padrón de Claves Públicas (estado revocado).
type EnMemoria struct {
	mu          sync.RWMutex
	suspendidas map[string]struct{} // clave: hex de la clave pública
}

// NuevoEnMemoria crea un registro vacío (ninguna clave suspendida).
func NuevoEnMemoria() *EnMemoria {
	return &EnMemoria{suspendidas: make(map[string]struct{})}
}

// Suspender marca una clave pública como suspendida. Idempotente.
func (r *EnMemoria) Suspender(clavePublica []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.suspendidas[hex.EncodeToString(clavePublica)] = struct{}{}
}

// Rehabilitar quita la suspensión de una clave.
func (r *EnMemoria) Rehabilitar(clavePublica []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.suspendidas, hex.EncodeToString(clavePublica))
}

// EstaSuspendida indica si la clave pública figura como suspendida. Una clave
// vacía nunca se considera suspendida (no hay firmante que evaluar).
func (r *EnMemoria) EstaSuspendida(clavePublica []byte) bool {
	if len(clavePublica) == 0 {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.suspendidas[hex.EncodeToString(clavePublica)]
	return ok
}
