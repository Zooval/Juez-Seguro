// Package contracts define los contratos de mensajería (DTOs y esquemas JSON)
// intercambiados sobre NATS JetStream entre el cliente y los microservicios.
// Son tipos de frontera (adaptadores), deliberadamente separados del dominio
// puro (regla §7.4). El esquema JSON canónico está en sobre_fallo.schema.json.
package contracts

import (
	"encoding/json"
	"errors"
	"time"
)

// VentanaAntiReplay es la ventana operativa máxima del Jitter (sección 5 del
// contexto): el validador rechaza todo sobre cuya marca de tiempo difiera del
// reloj del servidor en más de este margen.
const VentanaAntiReplay = 10 * time.Minute

// Errores de validación estructural del sobre.
var (
	ErrSobreSinNonce     = errors.New("contracts: el sobre debe incluir un nonce UUIDv7")
	ErrSobreSinDocumento = errors.New("contracts: el sobre debe incluir el documento cifrado")
	ErrSobreSinFirma     = errors.New("contracts: el sobre debe incluir la firma de grupo")
	ErrSobreSinClave     = errors.New("contracts: el sobre debe incluir la clave pública del tribunal")
	ErrVentanaExpirada   = errors.New("contracts: la marca de tiempo excede la ventana anti-replay de 10 minutos")
)

// SobreFallo es el mensaje que viaja del cliente Tauri al gateway y de ahí al
// validador. Los campos []byte se serializan como base64 en JSON (comportamiento
// estándar de encoding/json para slices de bytes).
type SobreFallo struct {
	Nonce                string    `json:"nonce"`                  // UUIDv7
	EmitidoEn            time.Time `json:"emitido_en"`             // RFC3339
	DocumentoCifrado     []byte    `json:"documento_cifrado"`      // base64
	FirmaGrupo           []byte    `json:"firma_grupo"`            // base64
	ClavePublicaTribunal []byte    `json:"clave_publica_tribunal"` // base64
	// CifradoIdentidad transporta la identidad del juez cifrada hacia la clave
	// de umbral de auditoría (SEC-15: desanonimización por umbral). Es opcional:
	// el backend NUNCA lo descifra ni lo necesita para validar (solo k auditores
	// colaborando pueden revelarlo). Forma en alambre: C1(32)||nonce(24)||AEAD,
	// producida por la crate `seguridad` (módulo `desanonimizacion`).
	CifradoIdentidad []byte `json:"cifrado_identidad,omitempty"` // base64, opcional
}

// Validar aplica validación estructural estricta sobre el sobre recibido en la
// frontera (mitiga inyección de JSON malformado) y verifica la ventana
// anti-replay respecto a `ahora`.
func (s SobreFallo) Validar(ahora time.Time) error {
	if s.Nonce == "" {
		return ErrSobreSinNonce
	}
	if len(s.DocumentoCifrado) == 0 {
		return ErrSobreSinDocumento
	}
	if len(s.FirmaGrupo) == 0 {
		return ErrSobreSinFirma
	}
	if len(s.ClavePublicaTribunal) == 0 {
		return ErrSobreSinClave
	}
	desfase := ahora.Sub(s.EmitidoEn)
	if desfase < 0 {
		desfase = -desfase
	}
	if desfase > VentanaAntiReplay {
		return ErrVentanaExpirada
	}
	return nil
}

// Serializar codifica el sobre para su transporte por NATS.
func (s SobreFallo) Serializar() ([]byte, error) {
	return json.Marshal(s)
}

// DeserializarSobreFallo decodifica un sobre recibido por NATS, devolviendo un
// error explícito si el JSON es inválido.
func DeserializarSobreFallo(datos []byte) (SobreFallo, error) {
	var s SobreFallo
	if err := json.Unmarshal(datos, &s); err != nil {
		return SobreFallo{}, err
	}
	return s, nil
}
