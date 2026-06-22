//! SEC-29 / SEC-11 — Clave maestra del outbox cifrado y su custodia.
//!
//! El almacén local (SQLite + SQLCipher) se cifra con una clave maestra de 256
//! bits. Esa clave:
//! - se genera con la fuente de entropía verificada de SEC-09 (sin RNG propio);
//! - se sobreescribe en memoria al destruirse (SEC-11, `ZeroizeOnDrop`);
//! - **nunca se escribe en claro en un archivo** (regla invariable del sistema):
//!   su custodia se delega a una [`BovedaClave`] respaldada por el almacén de
//!   credenciales del sistema operativo (adaptador externo a esta crate).
//!
//! Es deliberadamente una clave de cifrado simétrico para datos en reposo, no
//! una clave de identidad: la clave privada de firma del magistrado sigue sin
//! persistirse jamás (SEC-08/11).

use core::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::entropia::{self, ErrorEntropia};

/// Longitud de la clave maestra: 256 bits (clave en bruto de SQLCipher, sin KDF).
pub const LONGITUD_CLAVE: usize = 32;

/// Clave maestra de 256 bits del outbox cifrado. Se purga de memoria al soltarse.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ClaveOutbox([u8; LONGITUD_CLAVE]);

impl ClaveOutbox {
    /// Genera una clave nueva con la fuente de entropía verificada (SEC-09).
    /// Cancela con error si la entropía es insuficiente.
    pub fn generar() -> Result<Self, ErrorEntropia> {
        Ok(Self(entropia::bytes_aleatorios::<LONGITUD_CLAVE>()?))
    }

    /// Reconstruye la clave a partir de sus bytes (p. ej. recuperada de la
    /// bóveda del sistema operativo).
    pub fn desde_bytes(bytes: [u8; LONGITUD_CLAVE]) -> Self {
        Self(bytes)
    }

    /// Acceso de solo lectura a los bytes de la clave, para entregarlos a la
    /// bóveda al guardarla. No se expone por `Debug` ni se serializa.
    pub fn exponer(&self) -> &[u8; LONGITUD_CLAVE] {
        &self.0
    }

    /// Ejecuta `f` con la clave en su forma hexadecimal, lista para el
    /// `PRAGMA key = "x'...'"` de SQLCipher (clave en bruto, sin derivación de
    /// contraseña). La cadena hex es material sensible: se sobreescribe en
    /// memoria en cuanto `f` retorna, incluso si `f` entra en pánico.
    pub fn con_hex<R>(&self, f: impl FnOnce(&str) -> R) -> R {
        let mut hex = String::with_capacity(LONGITUD_CLAVE * 2);
        for b in self.0.iter() {
            hex.push_str(&format!("{b:02x}"));
        }
        let guardia = PurgaCadena(&mut hex);
        f(guardia.0)
    }
}

/// Oculta la clave en las trazas de depuración (SEC-11: no filtrar material).
impl fmt::Debug for ClaveOutbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClaveOutbox(<oculta>)")
    }
}

/// Guardián RAII que sobreescribe una cadena sensible al salir de ámbito (incl.
/// durante el desenrollado por pánico).
struct PurgaCadena<'a>(&'a mut String);

impl Drop for PurgaCadena<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Error de la bóveda que custodia la clave maestra en el sistema operativo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorBoveda {
    /// Falló el acceso al almacén de credenciales del SO.
    Acceso(String),
    /// El secreto recuperado no tiene la longitud de una clave de 256 bits.
    LongitudInvalida,
}

impl fmt::Display for ErrorBoveda {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorBoveda::Acceso(m) => write!(f, "bóveda de claves del sistema: {m}"),
            ErrorBoveda::LongitudInvalida => {
                write!(f, "el secreto custodiado no es una clave de 256 bits")
            }
        }
    }
}

impl std::error::Error for ErrorBoveda {}

/// Puerto de custodia de la clave maestra. El adaptador concreto la guarda en el
/// almacén de credenciales del sistema operativo (Windows Credential Manager,
/// Keychain, Secret Service), nunca en un archivo en claro.
pub trait BovedaClave {
    /// Recupera la clave custodiada, o `None` si aún no existe.
    fn cargar(&self) -> Result<Option<ClaveOutbox>, ErrorBoveda>;

    /// Guarda (o reemplaza) la clave en la bóveda.
    fn guardar(&self, clave: &ClaveOutbox) -> Result<(), ErrorBoveda>;
}

/// Error al aprovisionar la clave maestra del outbox.
#[derive(Debug)]
pub enum ErrorAprovisionar {
    /// La bóveda del sistema operativo falló.
    Boveda(ErrorBoveda),
    /// No se pudo generar la clave por entropía insuficiente (SEC-09).
    Entropia(ErrorEntropia),
}

impl fmt::Display for ErrorAprovisionar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorAprovisionar::Boveda(e) => write!(f, "{e}"),
            ErrorAprovisionar::Entropia(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ErrorAprovisionar {}

/// Obtiene la clave maestra de la bóveda, generándola y guardándola la primera
/// vez. Garantiza que entre reinicios del cliente (y, por tanto, entre cortes de
/// red prolongados) el outbox cifrado se abre siempre con la misma clave, sin
/// haberla escrito jamás en claro.
pub fn obtener_o_crear<B: BovedaClave>(boveda: &B) -> Result<ClaveOutbox, ErrorAprovisionar> {
    if let Some(clave) = boveda.cargar().map_err(ErrorAprovisionar::Boveda)? {
        return Ok(clave);
    }
    let clave = ClaveOutbox::generar().map_err(ErrorAprovisionar::Entropia)?;
    boveda.guardar(&clave).map_err(ErrorAprovisionar::Boveda)?;
    Ok(clave)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Bóveda en memoria para probar la lógica de aprovisionamiento sin tocar el
    /// almacén real del sistema operativo.
    #[derive(Default)]
    struct BovedaMemoria {
        guardada: RefCell<Option<[u8; LONGITUD_CLAVE]>>,
    }

    impl BovedaClave for BovedaMemoria {
        fn cargar(&self) -> Result<Option<ClaveOutbox>, ErrorBoveda> {
            Ok(self.guardada.borrow().map(ClaveOutbox::desde_bytes))
        }
        fn guardar(&self, clave: &ClaveOutbox) -> Result<(), ErrorBoveda> {
            *self.guardada.borrow_mut() = Some(*clave.exponer());
            Ok(())
        }
    }

    #[test]
    fn generar_produce_clave_no_nula_de_256_bits() {
        let c = ClaveOutbox::generar().expect("entropía del sistema sana");
        assert_eq!(c.exponer().len(), LONGITUD_CLAVE);
        assert!(c.exponer().iter().any(|&b| b != 0));
    }

    #[test]
    fn dos_generaciones_difieren() {
        let a = ClaveOutbox::generar().unwrap();
        let b = ClaveOutbox::generar().unwrap();
        assert_ne!(a.exponer(), b.exponer());
    }

    #[test]
    fn con_hex_entrega_64_caracteres_hex() {
        let c = ClaveOutbox::desde_bytes([0xAB; LONGITUD_CLAVE]);
        c.con_hex(|hex| {
            assert_eq!(hex.len(), LONGITUD_CLAVE * 2);
            assert_eq!(hex, "ab".repeat(LONGITUD_CLAVE));
        });
    }

    #[test]
    fn obtener_o_crear_genera_la_primera_vez_y_reusa_despues() {
        let boveda = BovedaMemoria::default();
        let primera = obtener_o_crear(&boveda).unwrap();
        let segunda = obtener_o_crear(&boveda).unwrap();
        assert_eq!(
            primera.exponer(),
            segunda.exponer(),
            "tras el primer arranque la clave debe ser estable entre reinicios"
        );
    }
}
