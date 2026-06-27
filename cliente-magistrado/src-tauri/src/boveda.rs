//! SEC-29 — Custodia de la clave maestra del outbox en el almacén de
//! credenciales del sistema operativo.
//!
//! Implementa el puerto [`BovedaClave`] usando `keyring`, que en Windows respalda
//! el secreto en el Administrador de Credenciales. La clave de 256 bits se guarda
//! como 64 caracteres hexadecimales y **nunca** se escribe en claro en un archivo
//! del cliente (regla invariable del sistema).

use keyring::Entry;
use seguridad::outbox::{BovedaClave, ClaveOutbox, ErrorBoveda, LONGITUD_CLAVE};

/// Bóveda respaldada por el almacén de credenciales del SO.
pub struct BovedaKeyring {
    servicio: String,
    cuenta: String,
}

impl BovedaKeyring {
    /// Crea la bóveda para un `servicio` y `cuenta` (etiquetas con las que el SO
    /// indexa el secreto).
    pub fn nueva(servicio: impl Into<String>, cuenta: impl Into<String>) -> Self {
        Self {
            servicio: servicio.into(),
            cuenta: cuenta.into(),
        }
    }

    fn entrada(&self) -> Result<Entry, ErrorBoveda> {
        Entry::new(&self.servicio, &self.cuenta).map_err(|e| ErrorBoveda::Acceso(e.to_string()))
    }
}

impl BovedaClave for BovedaKeyring {
    fn cargar(&self) -> Result<Option<ClaveOutbox>, ErrorBoveda> {
        match self.entrada()?.get_password() {
            Ok(hex) => Ok(Some(clave_desde_hex(&hex)?)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(ErrorBoveda::Acceso(e.to_string())),
        }
    }

    fn guardar(&self, clave: &ClaveOutbox) -> Result<(), ErrorBoveda> {
        let entrada = self.entrada()?;
        clave
            .con_hex(|hex| entrada.set_password(hex))
            .map_err(|e| ErrorBoveda::Acceso(e.to_string()))
    }
}

/// Decodifica los 64 caracteres hexadecimales de la clave a sus 32 bytes. Un
/// largo o un dígito inválido se reportan como secreto corrupto.
fn clave_desde_hex(hex: &str) -> Result<ClaveOutbox, ErrorBoveda> {
    if hex.len() != LONGITUD_CLAVE * 2 {
        return Err(ErrorBoveda::LongitudInvalida);
    }
    let mut bytes = [0u8; LONGITUD_CLAVE];
    for (i, par) in hex.as_bytes().chunks_exact(2).enumerate() {
        let alto = digito_hex(par[0]).ok_or(ErrorBoveda::LongitudInvalida)?;
        let bajo = digito_hex(par[1]).ok_or(ErrorBoveda::LongitudInvalida)?;
        bytes[i] = (alto << 4) | bajo;
    }
    Ok(ClaveOutbox::desde_bytes(bytes))
}

fn digito_hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_invalido_es_error() {
        assert_eq!(
            clave_desde_hex("xyz").unwrap_err(),
            ErrorBoveda::LongitudInvalida
        );
        assert_eq!(
            clave_desde_hex(&"z".repeat(64)).unwrap_err(),
            ErrorBoveda::LongitudInvalida
        );
    }

    #[test]
    fn hex_valido_reconstruye_la_clave() {
        let clave = ClaveOutbox::desde_bytes([0x3C; LONGITUD_CLAVE]);
        let reconstruida = clave.con_hex(clave_desde_hex).unwrap();
        assert_eq!(reconstruida.exponer(), clave.exponer());
    }
}
