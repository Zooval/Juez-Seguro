//! SEC-09 — Fuente de aleatoriedad criptográficamente segura con verificación
//! de salud previa a la firma.
//!
//! Criterio de aceptación:
//! > Dado un proceso de firma, cuando se requiera aleatoriedad, entonces el
//! > sistema debe usar un generador criptográficamente seguro (OsRng). Dada una
//! > fuente de entropía insuficiente, cuando se intente firmar, entonces el
//! > sistema debe cancelar la operación.
//!
//! Regla §7.2 (cero criptografía casera): la aleatoriedad proviene
//! exclusivamente del CSPRNG del sistema operativo a través de
//! `rand_core::OsRng`; aquí no se implementa ningún generador propio. La
//! responsabilidad de este módulo es *verificar* que esa fuente está disponible
//! y sana, y *cancelar* la operación (devolviendo un error) cuando no lo está.

use core::fmt;

use rand_core::{OsRng, RngCore};
use zeroize::Zeroize;

/// Bytes extraídos en cada muestra de la prueba de salud.
const TAMANO_MUESTRA: usize = 32;

/// Error que cancela cualquier operación criptográfica cuando la fuente de
/// entropía no es confiable (SEC-09).
#[derive(Debug, PartialEq, Eq)]
pub enum ErrorEntropia {
    /// El CSPRNG del sistema operativo no está disponible o devolvió un error.
    FuenteNoDisponible,
    /// La fuente respondió, pero no superó la prueba de salud (bytes nulos o
    /// constantes entre muestras), indicio de un generador atascado.
    SaludInsuficiente,
}

impl fmt::Display for ErrorEntropia {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorEntropia::FuenteNoDisponible => {
                write!(f, "la fuente de entropía del sistema no está disponible")
            }
            ErrorEntropia::SaludInsuficiente => {
                write!(f, "la fuente de entropía no superó la prueba de salud")
            }
        }
    }
}

impl std::error::Error for ErrorEntropia {}

/// Abstracción de una fuente de bytes aleatorios.
///
/// Regla §7.4: desacopla la lógica de verificación de `OsRng`, permitiendo
/// inyectar fuentes de prueba (fallidas o atascadas) sin tocar el camino de
/// producción.
pub trait FuenteEntropia {
    /// Rellena `destino` con bytes aleatorios, o devuelve un error si la fuente
    /// falla.
    fn rellenar(&mut self, destino: &mut [u8]) -> Result<(), ErrorEntropia>;
}

/// Fuente de producción respaldada por el CSPRNG del sistema operativo.
pub struct FuenteSistema(OsRng);

impl FuenteSistema {
    /// Crea la fuente del sistema.
    pub fn nueva() -> Self {
        FuenteSistema(OsRng)
    }
}

impl Default for FuenteSistema {
    fn default() -> Self {
        Self::nueva()
    }
}

impl FuenteEntropia for FuenteSistema {
    fn rellenar(&mut self, destino: &mut [u8]) -> Result<(), ErrorEntropia> {
        self.0
            .try_fill_bytes(destino)
            .map_err(|_| ErrorEntropia::FuenteNoDisponible)
    }
}

// `FuenteSistema` también expone la interfaz `RngCore`/`CryptoRng` delegando en
// el `OsRng` interno, para que —una vez superada la prueba de salud (SEC-09)—
// pueda alimentar directamente a frost-ed25519 en la generación y firma de
// claves (SEC-08, SEC-10) sin filtrar el tipo concreto del CSPRNG.
impl RngCore for FuenteSistema {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }

    fn fill_bytes(&mut self, destino: &mut [u8]) {
        self.0.fill_bytes(destino)
    }

    fn try_fill_bytes(&mut self, destino: &mut [u8]) -> Result<(), rand_core::Error> {
        self.0.try_fill_bytes(destino)
    }
}

impl rand_core::CryptoRng for FuenteSistema {}

/// Verifica que `fuente` está disponible y sana antes de usarla para firmar.
///
/// Extrae dos muestras independientes y las rechaza si alguna extracción falla
/// (`FuenteNoDisponible`), si una muestra es íntegramente nula o si ambas
/// coinciden (`SaludInsuficiente`, señal de un generador atascado). Las muestras
/// se borran de memoria al terminar, sin importar el resultado (anticipa
/// SEC-11).
pub fn verificar_salud<F: FuenteEntropia>(fuente: &mut F) -> Result<(), ErrorEntropia> {
    let mut muestra_a = [0u8; TAMANO_MUESTRA];
    let mut muestra_b = [0u8; TAMANO_MUESTRA];

    let resultado = evaluar_muestras(fuente, &mut muestra_a, &mut muestra_b);

    muestra_a.zeroize();
    muestra_b.zeroize();
    resultado
}

fn evaluar_muestras<F: FuenteEntropia>(
    fuente: &mut F,
    muestra_a: &mut [u8; TAMANO_MUESTRA],
    muestra_b: &mut [u8; TAMANO_MUESTRA],
) -> Result<(), ErrorEntropia> {
    fuente.rellenar(muestra_a)?;
    fuente.rellenar(muestra_b)?;

    let nula = muestra_a.iter().all(|&b| b == 0) || muestra_b.iter().all(|&b| b == 0);
    if nula || muestra_a == muestra_b {
        return Err(ErrorEntropia::SaludInsuficiente);
    }
    Ok(())
}

/// Devuelve una fuente del sistema ya verificada, lista para alimentar la
/// generación de claves y la firma (SEC-08). Si la verificación falla, la
/// operación se cancela devolviendo el error (SEC-09).
pub fn fuente_verificada() -> Result<FuenteSistema, ErrorEntropia> {
    let mut fuente = FuenteSistema::nueva();
    verificar_salud(&mut fuente)?;
    Ok(fuente)
}

/// Extrae `N` bytes aleatorios de una fuente del sistema previamente verificada.
/// Cancela con error si la entropía es insuficiente.
pub fn bytes_aleatorios<const N: usize>() -> Result<[u8; N], ErrorEntropia> {
    let mut fuente = fuente_verificada()?;
    let mut destino = [0u8; N];
    fuente.rellenar(&mut destino)?;
    Ok(destino)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fuente que siempre falla: simula entropía no disponible.
    struct FuenteFallida;
    impl FuenteEntropia for FuenteFallida {
        fn rellenar(&mut self, _: &mut [u8]) -> Result<(), ErrorEntropia> {
            Err(ErrorEntropia::FuenteNoDisponible)
        }
    }

    /// Fuente que siempre devuelve el mismo byte: simula un generador atascado.
    struct FuenteConstante(u8);
    impl FuenteEntropia for FuenteConstante {
        fn rellenar(&mut self, destino: &mut [u8]) -> Result<(), ErrorEntropia> {
            destino.iter_mut().for_each(|b| *b = self.0);
            Ok(())
        }
    }

    #[test]
    fn sistema_supera_prueba_de_salud() {
        let mut fuente = FuenteSistema::nueva();
        assert!(verificar_salud(&mut fuente).is_ok());
    }

    #[test]
    fn fuente_no_disponible_cancela_la_operacion() {
        let mut fuente = FuenteFallida;
        assert_eq!(
            verificar_salud(&mut fuente),
            Err(ErrorEntropia::FuenteNoDisponible)
        );
    }

    #[test]
    fn generador_constante_se_detecta_como_atascado() {
        let mut fuente = FuenteConstante(0xAB);
        assert_eq!(
            verificar_salud(&mut fuente),
            Err(ErrorEntropia::SaludInsuficiente)
        );
    }

    #[test]
    fn generador_en_cero_se_detecta() {
        let mut fuente = FuenteConstante(0x00);
        assert_eq!(
            verificar_salud(&mut fuente),
            Err(ErrorEntropia::SaludInsuficiente)
        );
    }

    #[test]
    fn fuente_verificada_entrega_muestras_distintas() {
        let a = bytes_aleatorios::<32>().expect("la fuente del sistema debe estar sana");
        let b = bytes_aleatorios::<32>().expect("la fuente del sistema debe estar sana");
        assert_ne!(
            a, b,
            "dos extracciones independientes no deberían coincidir"
        );
        assert!(a.iter().any(|&x| x != 0), "la muestra no debería ser nula");
    }
}
