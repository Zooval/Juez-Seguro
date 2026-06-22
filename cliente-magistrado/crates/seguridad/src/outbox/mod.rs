//! SEC-29 — Patrón Outbox: cola local cifrada para resiliencia ante redes
//! intermitentes.
//!
//! Este módulo contiene únicamente la lógica **pura** del patrón (regla §7.4):
//! el modelo de la cola ([`entrada`]), la clave maestra del cifrado en reposo y
//! su custodia ([`clave`]) y la orquestación de la retransmisión
//! ([`sincronizacion`]). El almacén cifrado concreto (SQLite + SQLCipher) y el
//! transporte concreto (HTTP al gateway) son adaptadores que implementan los
//! puertos [`entrada::AlmacenOutbox`], [`entrada::Transmisor`] y
//! [`clave::BovedaClave`] desde fuera de esta crate.

pub mod clave;
pub mod entrada;
pub mod sincronizacion;

pub use clave::{obtener_o_crear, BovedaClave, ClaveOutbox, ErrorBoveda, LONGITUD_CLAVE};
pub use entrada::{
    AlmacenOutbox, EntradaOutbox, ErrorOutbox, EstadoEntrada, ResultadoEnvio, Transmisor,
};
pub use sincronizacion::{sincronizar, ResumenSync};
