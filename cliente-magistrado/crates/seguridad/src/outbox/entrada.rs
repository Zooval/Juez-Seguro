//! SEC-29 — Modelo de la cola local (Patrón Outbox) y puertos de persistencia y
//! transporte.
//!
//! Criterio de aceptación:
//! > Dado un entorno con conectividad intermitente, cuando la red falle durante
//! > o después de la firma, el sistema cliente debe encolar el documento de
//! > forma cifrada en el almacenamiento SQLite local (Patrón Outbox). Dada la
//! > restauración de la red, el sistema debe transmitir el documento sin
//! > requerir re-firmado, purgando la cola local tras la confirmación de
//! > recepción (ACK) del backend.
//!
//! Esta es lógica pura (regla §7.4): define el registro de la cola, los estados
//! y las **interfaces** de almacenamiento ([`AlmacenOutbox`]) y de transporte
//! ([`Transmisor`]). El motor cifrado concreto (SQLCipher) y el transporte
//! concreto (HTTP al gateway) son adaptadores que viven fuera de esta crate y se
//! inyectan, de modo que la orquestación pueda probarse sin BD ni red.

use core::fmt;

/// Estado de una entrada en la cola local.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EstadoEntrada {
    /// A la espera de transmitirse al backend. Se reintenta en cada sincronización.
    Pendiente,
    /// El backend la rechazó de forma permanente (p. ej. firma inválida): se
    /// aparca para no reintentarla en bucle y permitir su inspección.
    Rechazado,
}

impl EstadoEntrada {
    /// Representación estable para persistir en la columna `estado`.
    pub fn como_texto(self) -> &'static str {
        match self {
            EstadoEntrada::Pendiente => "pendiente",
            EstadoEntrada::Rechazado => "rechazado",
        }
    }

    /// Reconstruye el estado desde su forma persistida. Un valor desconocido se
    /// trata como dato corrupto (error explícito, sin silenciarlo).
    pub fn desde_texto(texto: &str) -> Result<Self, ErrorOutbox> {
        match texto {
            "pendiente" => Ok(EstadoEntrada::Pendiente),
            "rechazado" => Ok(EstadoEntrada::Rechazado),
            otro => Err(ErrorOutbox::Almacen(format!(
                "estado de entrada desconocido en la cola: {otro}"
            ))),
        }
    }
}

/// Registro de la cola local: un sobre firmado pendiente de entrega.
///
/// El campo [`Self::sobre`] guarda los bytes **inmutables** del sobre ya firmado
/// (el `SobreFallo` serializado). La cola jamás los modifica: la retransmisión
/// reenvía exactamente estos bytes, garantizando que el documento se transmite
/// «sin requerir re-firmado» (SEC-29).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntradaOutbox {
    /// Nonce UUIDv7 del sobre. Clave única de la cola: hace idempotente el
    /// encolado y el deduplicado anti-replay del backend.
    pub nonce: String,
    /// Sobre firmado serializado (artefacto inmutable). Nunca se re-firma.
    pub sobre: Vec<u8>,
    /// Estado actual de la entrega.
    pub estado: EstadoEntrada,
    /// Número de intentos de transmisión realizados.
    pub intentos: u32,
    /// Marca de encolado (ms desde época Unix).
    pub encolado_en_ms: u64,
    /// Marca de la última actualización (ms desde época Unix).
    pub actualizado_en_ms: u64,
}

impl EntradaOutbox {
    /// Crea una entrada nueva en estado [`EstadoEntrada::Pendiente`] con cero
    /// intentos. `nonce` debe ser el UUIDv7 del sobre y `sobre` sus bytes ya
    /// firmados.
    pub fn nueva(nonce: impl Into<String>, sobre: Vec<u8>, ahora_ms: u64) -> Self {
        Self {
            nonce: nonce.into(),
            sobre,
            estado: EstadoEntrada::Pendiente,
            intentos: 0,
            encolado_en_ms: ahora_ms,
            actualizado_en_ms: ahora_ms,
        }
    }
}

/// Error de la capa de cola: falla de persistencia o dato corrupto en el almacén.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorOutbox {
    /// El almacén cifrado falló o devolvió datos inconsistentes. El mensaje
    /// describe la causa sin filtrar material sensible.
    Almacen(String),
}

impl fmt::Display for ErrorOutbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorOutbox::Almacen(m) => write!(f, "almacén de la cola local: {m}"),
        }
    }
}

impl std::error::Error for ErrorOutbox {}

/// Puerto de persistencia de la cola local. El adaptador concreto cifra en
/// reposo (SQLite + SQLCipher). Las implementaciones deben ser seguras para uso
/// concurrente (la sincronización corre en un hilo aparte de la UI).
pub trait AlmacenOutbox {
    /// Encola un sobre firmado. Idempotente respecto al nonce: reencolar el
    /// mismo nonce no duplica la entrada (clave primaria).
    fn encolar(&self, entrada: &EntradaOutbox) -> Result<(), ErrorOutbox>;

    /// Devuelve hasta `limite` entradas pendientes, de la más antigua a la más
    /// reciente (orden de encolado), para transmitirlas en ese orden.
    fn pendientes(&self, limite: usize) -> Result<Vec<EntradaOutbox>, ErrorOutbox>;

    /// Elimina definitivamente la entrada del nonce dado tras el ACK del backend
    /// (purga de la cola local, SEC-29).
    fn purgar(&self, nonce: &str) -> Result<(), ErrorOutbox>;

    /// Marca la entrada como [`EstadoEntrada::Rechazado`] (rechazo permanente del
    /// backend) para que deje de reintentarse.
    fn marcar_rechazado(&self, nonce: &str) -> Result<(), ErrorOutbox>;

    /// Incrementa el contador de intentos de la entrada y actualiza su marca de
    /// tiempo, sin cambiar su estado (reintento por red caída).
    fn registrar_intento(&self, nonce: &str, ahora_ms: u64) -> Result<(), ErrorOutbox>;
}

/// Resultado de un intento de transmisión de un sobre al backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoEnvio {
    /// El backend confirmó la recepción (ACK, HTTP 202). La entrada debe purgarse.
    Confirmado,
    /// La red falló o el backend no está disponible (timeout, 5xx). La entrada se
    /// conserva y se reintenta en una sincronización posterior.
    FalloRed,
    /// El backend rechazó el sobre de forma permanente (p. ej. 4xx: credencial o
    /// firma inválida). La entrada se aparca; el motivo no expone datos sensibles.
    Rechazado(String),
}

/// Puerto de transporte: entrega un sobre firmado al backend. El adaptador
/// concreto añade la credencial de sesión vigente y hace el `POST /fallos` al
/// gateway. Recibe los bytes del sobre **tal cual** se encolaron (sin re-firmar).
pub trait Transmisor {
    /// Intenta entregar `sobre` al backend y reporta el desenlace.
    fn enviar(&self, sobre: &[u8]) -> ResultadoEnvio;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entrada_nueva_arranca_pendiente_sin_intentos() {
        let e = EntradaOutbox::nueva("018f-7-aaaa", b"sobre".to_vec(), 1_000);
        assert_eq!(e.estado, EstadoEntrada::Pendiente);
        assert_eq!(e.intentos, 0);
        assert_eq!(e.encolado_en_ms, 1_000);
        assert_eq!(e.actualizado_en_ms, 1_000);
    }

    #[test]
    fn estado_ida_y_vuelta_por_texto() {
        for estado in [EstadoEntrada::Pendiente, EstadoEntrada::Rechazado] {
            assert_eq!(
                EstadoEntrada::desde_texto(estado.como_texto()).unwrap(),
                estado
            );
        }
    }

    #[test]
    fn estado_desconocido_es_error_explicito() {
        assert!(matches!(
            EstadoEntrada::desde_texto("zzz"),
            Err(ErrorOutbox::Almacen(_))
        ));
    }
}
