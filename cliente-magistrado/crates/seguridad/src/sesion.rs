//! SEC-03 — Gating de acciones críticas por autenticación y expiración de sesión.
//!
//! Criterio de aceptación (FIA_UAU.2):
//! > Dado un usuario no autenticado, cuando intente redactar, firmar o publicar
//! > un fallo, el sistema debe impedir la acción. Dado un usuario autenticado,
//! > cuando su sesión expire, deberá autenticarse nuevamente antes de continuar.
//!
//! Esta es lógica pura: el tiempo se pasa como parámetro (`ahora_ms`,
//! milisegundos monótonos) para que sea verificable sin depender del reloj real.
//! La capa Tauri provee el tiempo del sistema y guarda la sesión en su estado.

use core::fmt;

/// Motivo por el que se impide una acción crítica.
#[derive(Debug, PartialEq, Eq)]
pub enum ErrorSesion {
    /// No hay sesión: el usuario no se ha autenticado.
    NoAutenticado,
    /// La sesión existía pero expiró; debe autenticarse de nuevo.
    SesionExpirada,
}

impl fmt::Display for ErrorSesion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorSesion::NoAutenticado => write!(f, "debe autenticarse antes de esta acción"),
            ErrorSesion::SesionExpirada => write!(f, "la sesión expiró; vuelva a autenticarse"),
        }
    }
}

impl std::error::Error for ErrorSesion {}

/// Sesión autenticada de un magistrado, con instante de expiración.
pub struct Sesion {
    sujeto: String,
    expira_en_ms: u64,
}

impl Sesion {
    /// Abre una sesión para `sujeto`, válida `duracion_ms` desde `ahora_ms`.
    pub fn nueva(sujeto: impl Into<String>, ahora_ms: u64, duracion_ms: u64) -> Self {
        Sesion {
            sujeto: sujeto.into(),
            expira_en_ms: ahora_ms.saturating_add(duracion_ms),
        }
    }

    /// Identidad asociada a la sesión.
    pub fn sujeto(&self) -> &str {
        &self.sujeto
    }

    /// Indica si la sesión sigue vigente en `ahora_ms`.
    pub fn esta_activa(&self, ahora_ms: u64) -> bool {
        ahora_ms < self.expira_en_ms
    }
}

/// Autoriza una acción crítica (redactar, firmar o publicar un fallo) solo si hay
/// una sesión autenticada y vigente. Devuelve el motivo del rechazo en otro caso.
pub fn autorizar_accion(sesion: Option<&Sesion>, ahora_ms: u64) -> Result<(), ErrorSesion> {
    match sesion {
        None => Err(ErrorSesion::NoAutenticado),
        Some(s) if !s.esta_activa(ahora_ms) => Err(ErrorSesion::SesionExpirada),
        Some(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DURACION: u64 = 30 * 60 * 1000; // 30 minutos

    #[test]
    fn sin_sesion_se_impide_la_accion() {
        assert_eq!(
            autorizar_accion(None, 1_000),
            Err(ErrorSesion::NoAutenticado)
        );
    }

    #[test]
    fn sesion_activa_autoriza() {
        let s = Sesion::nueva("juez.azul", 1_000, DURACION);
        assert!(autorizar_accion(Some(&s), 1_000 + 60_000).is_ok());
    }

    #[test]
    fn sesion_expirada_obliga_reautenticar() {
        let s = Sesion::nueva("juez.azul", 1_000, DURACION);
        let despues = 1_000 + DURACION + 1;
        assert_eq!(
            autorizar_accion(Some(&s), despues),
            Err(ErrorSesion::SesionExpirada)
        );
    }

    #[test]
    fn limite_de_expiracion() {
        let s = Sesion::nueva("juez.azul", 0, DURACION);
        assert!(s.esta_activa(DURACION - 1));
        assert!(!s.esta_activa(DURACION)); // en el instante exacto ya no es válida
    }
}
