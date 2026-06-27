//! SEC-14 — Inyección de retrasos aleatorios (jitter) en la transmisión.
//!
//! Criterio de aceptación:
//! > Dado un observador de red, cuando un juez interactúe con el sistema,
//! > entonces no debe poder identificar el momento exacto de emisión del fallo
//! > gracias a la inyección de retrasos aleatorios programados (Jitter).
//!
//! El instante en que el magistrado pulsa «emitir» se desacopla del instante en
//! que el paquete sale del cliente: la transmisión se difiere un tiempo aleatorio
//! dentro de una ventana, de modo que un observador de red no pueda correlacionar
//! ambos momentos.
//!
//! Lógica pura (regla §7.4): el cálculo del retraso depende solo de la fuente de
//! entropía verificada (SEC-09); el `sleep` real lo ejecuta el adaptador de
//! transporte en un hilo en segundo plano. El retraso máximo debe permanecer
//! dentro de la ventana anti-replay del backend (10 min): así un sobre diferido
//! sigue siendo aceptado.

use core::fmt;
use core::time::Duration;

use crate::entropia::{self, ErrorEntropia, FuenteEntropia};

/// Error de configuración de la ventana de jitter.
#[derive(Debug, PartialEq, Eq)]
pub enum ErrorJitter {
    /// El mínimo supera al máximo.
    RangoInvalido,
}

impl fmt::Display for ErrorJitter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorJitter::RangoInvalido => {
                write!(
                    f,
                    "la ventana de jitter es inválida: el mínimo supera al máximo"
                )
            }
        }
    }
}

impl std::error::Error for ErrorJitter {}

/// Ventana `[min, max]` (en milisegundos) dentro de la cual se sortea el retraso.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VentanaJitter {
    min_ms: u64,
    max_ms: u64,
}

impl VentanaJitter {
    /// Crea la ventana. Falla si `min_ms > max_ms`.
    pub fn nueva(min_ms: u64, max_ms: u64) -> Result<Self, ErrorJitter> {
        if min_ms > max_ms {
            return Err(ErrorJitter::RangoInvalido);
        }
        Ok(Self { min_ms, max_ms })
    }

    /// Límite inferior de la ventana, en milisegundos.
    pub fn min_ms(&self) -> u64 {
        self.min_ms
    }

    /// Límite superior de la ventana, en milisegundos.
    pub fn max_ms(&self) -> u64 {
        self.max_ms
    }

    /// Sortea un retraso uniforme dentro de la ventana usando `fuente`. El sesgo
    /// del módulo es despreciable: el ancho de la ventana es ínfimo frente a 2⁶⁴.
    pub fn retraso<F: FuenteEntropia>(&self, fuente: &mut F) -> Result<Duration, ErrorEntropia> {
        let span = self.max_ms - self.min_ms;
        if span == 0 {
            return Ok(Duration::from_millis(self.min_ms));
        }
        let mut bytes = [0u8; 8];
        fuente.rellenar(&mut bytes)?;
        let valor = u64::from_le_bytes(bytes);
        let ms = self.min_ms + (valor % (span + 1));
        Ok(Duration::from_millis(ms))
    }

    /// Sortea un retraso usando la fuente del sistema verificada (SEC-09). Si la
    /// entropía no está sana, cancela (no se debe transmitir con un retraso
    /// predecible).
    pub fn retraso_del_sistema(&self) -> Result<Duration, ErrorEntropia> {
        let mut fuente = entropia::fuente_verificada()?;
        self.retraso(&mut fuente)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fuente que entrega bytes fijos, para verificar el mapeo a un retraso.
    struct FuenteFija([u8; 8]);
    impl FuenteEntropia for FuenteFija {
        fn rellenar(&mut self, destino: &mut [u8]) -> Result<(), ErrorEntropia> {
            for (d, s) in destino.iter_mut().zip(self.0.iter().cycle()) {
                *d = *s;
            }
            Ok(())
        }
    }

    #[test]
    fn rango_invalido_se_rechaza() {
        assert_eq!(VentanaJitter::nueva(10, 5), Err(ErrorJitter::RangoInvalido));
    }

    #[test]
    fn ventana_de_ancho_cero_siempre_da_el_minimo() {
        let v = VentanaJitter::nueva(2_000, 2_000).unwrap();
        let mut fuente = FuenteFija([0xFF; 8]);
        assert_eq!(
            v.retraso(&mut fuente).unwrap(),
            Duration::from_millis(2_000)
        );
    }

    #[test]
    fn bytes_en_cero_dan_el_limite_inferior() {
        let v = VentanaJitter::nueva(1_000, 10_000).unwrap();
        let mut fuente = FuenteFija([0x00; 8]);
        assert_eq!(
            v.retraso(&mut fuente).unwrap(),
            Duration::from_millis(1_000)
        );
    }

    #[test]
    fn el_retraso_siempre_cae_dentro_de_la_ventana() {
        let v = VentanaJitter::nueva(500, 9_500).unwrap();
        // Varios patrones de bytes deben mapear siempre dentro de [min, max].
        for patron in [
            [0x00; 8],
            [0xFF; 8],
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF],
            [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x11, 0x22, 0x33],
        ] {
            let mut fuente = FuenteFija(patron);
            let d = v.retraso(&mut fuente).unwrap().as_millis() as u64;
            assert!((500..=9_500).contains(&d), "retraso fuera de ventana: {d}");
        }
    }

    #[test]
    fn la_fuente_del_sistema_produce_un_retraso_valido() {
        let v = VentanaJitter::nueva(0, 5_000).unwrap();
        let d = v.retraso_del_sistema().expect("entropía del sistema sana");
        assert!(d <= Duration::from_millis(5_000));
    }
}
