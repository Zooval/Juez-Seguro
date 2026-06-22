//! SEC-29 — Transmisor HTTP: entrega los sobres encolados al gateway.
//!
//! Implementa el puerto [`Transmisor`]. Por cada sobre:
//! 1. **Refresca `emitido_en`** a la hora actual. La firma de grupo cubre solo
//!    `documento_cifrado` (lo verifica el validador), así que actualizar la marca
//!    de tiempo NO re-firma el documento; es lo que permite retransmitir un sobre
//!    que esperó en la cola más que la ventana anti-replay de 10 minutos.
//! 2. Obtiene una **credencial de sesión fresca** del gateway (`/identificacion`).
//!    El nonce de sesión es de un solo uso, por lo que cada intento renueva el token.
//! 3. Hace `POST /fallos`. Un 202 es el ACK que purga la entrada de la cola.
//!
//! En producción el gateway está tras Traefik con mTLS; el agente HTTP se
//! construye una sola vez para reutilizar conexiones.

use std::time::Duration;

use serde::Deserialize;
use seguridad::outbox::{ResultadoEnvio, Transmisor};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Credencial de sesión que emite el gateway en `/identificacion` (SEC-04).
#[derive(Deserialize, serde::Serialize, Clone)]
struct TokenSesion {
    sujeto: String,
    nonce: String,
    firma: String, // hex
}

/// Transmisor que reenvía sobres firmados al gateway del sistema.
pub struct TransmisorHttpGateway {
    base_url: String,
    identificador: String,
    agente: ureq::Agent,
}

impl TransmisorHttpGateway {
    /// Construye el transmisor para un `identificador` de magistrado contra la
    /// `base_url` del gateway (p. ej. `http://127.0.0.1:8080`).
    pub fn nuevo(base_url: impl Into<String>, identificador: impl Into<String>) -> Self {
        let agente = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(5))
            .timeout_read(Duration::from_secs(10))
            .build();
        Self {
            base_url: base_url.into(),
            identificador: identificador.into(),
            agente,
        }
    }

    /// Refresca `emitido_en` del sobre sin tocar el documento ni la firma.
    fn preparar(&self, sobre: &[u8]) -> Result<serde_json::Value, ()> {
        let mut valor: serde_json::Value = serde_json::from_slice(sobre).map_err(|_| ())?;
        let objeto = valor.as_object_mut().ok_or(())?;
        let ahora = OffsetDateTime::now_utc().format(&Rfc3339).map_err(|_| ())?;
        objeto.insert("emitido_en".into(), serde_json::Value::String(ahora));
        Ok(valor)
    }

    /// Pide una credencial de sesión fresca al gateway.
    fn identificar(&self) -> Result<TokenSesion, ResultadoEnvio> {
        let url = format!("{}/identificacion", self.base_url);
        let cuerpo = serde_json::json!({ "identificador": self.identificador });
        match self.agente.post(&url).send_json(cuerpo) {
            Ok(resp) => resp
                .into_json::<TokenSesion>()
                .map_err(|_| ResultadoEnvio::Rechazado("respuesta de sesión ilegible".into())),
            Err(e) => Err(clasificar(e, "identificación")),
        }
    }

    fn emitir(&self, token: TokenSesion, fallo: serde_json::Value) -> ResultadoEnvio {
        let url = format!("{}/fallos", self.base_url);
        let cuerpo = serde_json::json!({ "sesion": token, "fallo": fallo });
        match self.agente.post(&url).send_json(cuerpo) {
            Ok(_) => ResultadoEnvio::Confirmado, // 2xx (202 Accepted): ACK del backend
            Err(e) => clasificar(e, "emisión"),
        }
    }
}

impl Transmisor for TransmisorHttpGateway {
    fn enviar(&self, sobre: &[u8]) -> ResultadoEnvio {
        let fallo = match self.preparar(sobre) {
            Ok(v) => v,
            Err(()) => {
                return ResultadoEnvio::Rechazado("sobre local ilegible o corrupto".into())
            }
        };
        let token = match self.identificar() {
            Ok(t) => t,
            Err(resultado) => return resultado,
        };
        self.emitir(token, fallo)
    }
}

/// Traduce un error de ureq a un desenlace de transmisión. Los códigos
/// transitorios (lockout, backend caído) se reintentan; los permanentes (4xx de
/// credencial/firma) aparcan el sobre.
fn clasificar(error: ureq::Error, etapa: &str) -> ResultadoEnvio {
    match error {
        // Sin respuesta del servidor: red caída, timeout, DNS, etc.
        ureq::Error::Transport(_) => ResultadoEnvio::FalloRed,
        ureq::Error::Status(codigo, _) => match codigo {
            // Lockout (SEC-05) o backend temporalmente no disponible: reintentar.
            429 | 502 | 503 | 504 => ResultadoEnvio::FalloRed,
            // Rechazo permanente para este sobre/credencial.
            _ => ResultadoEnvio::Rechazado(format!("{etapa}: el gateway respondió {codigo}")),
        },
    }
}
