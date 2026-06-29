//! Núcleo de seguridad puro del cliente magistrado.
//!
//! Esta crate NO depende de Tauri ni de ninguna capa de UI o red (regla §7.4:
//! diseño desacoplado). Contiene únicamente la lógica criptográfica del borde
//! del sistema (SEC-08 generación de claves, SEC-09 entropía, SEC-11 purga de
//! memoria), de modo que pueda probarse en aislamiento y auditarse sin arrastrar
//! el framework de la aplicación.

pub mod claves;
pub mod desanonimizacion;
pub mod dkg;
pub mod entropia;
pub mod firma_umbral;
pub mod jitter;
pub mod outbox;
pub mod purga;
pub mod saneamiento;
pub mod sesion;
