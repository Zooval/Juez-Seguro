//! SEC-29 — Orquestación de la retransmisión: drena la cola local contra el
//! transmisor y purga tras el ACK.
//!
//! Lógica pura (regla §7.4): no conoce ni la BD ni la red, solo coordina los
//! puertos [`AlmacenOutbox`] y [`Transmisor`]. Esto permite verificar el
//! comportamiento ante red caída, ACK y rechazo permanente con dobles de prueba.

use super::entrada::{AlmacenOutbox, ErrorOutbox, ResultadoEnvio, Transmisor};

/// Resumen del ciclo de sincronización, para que la UI informe el progreso.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ResumenSync {
    /// Sobres confirmados por el backend (ACK) y purgados de la cola.
    pub confirmados: usize,
    /// Sobres rechazados de forma permanente y aparcados.
    pub rechazados: usize,
    /// Entradas que siguen pendientes tras el ciclo (por red caída).
    pub pendientes_restantes: usize,
    /// `true` si el ciclo se cortó porque la red dejó de responder.
    pub corte_por_red: bool,
}

/// Drena hasta `limite` entradas pendientes entregándolas al `transmisor` en
/// orden de encolado. Por cada entrada:
/// - **Confirmado** (ACK): se purga de la cola local (SEC-29).
/// - **Rechazado** (permanente): se aparca para no reintentarla en bucle.
/// - **FalloRed**: se registra el intento y se **detiene** el ciclo, ya que la
///   red no está disponible; las restantes se reintentarán más tarde.
///
/// Los bytes entregados al transmisor son los encolados sin modificación: el
/// sobre se retransmite «sin requerir re-firmado».
pub fn sincronizar<A, T>(
    almacen: &A,
    transmisor: &T,
    ahora_ms: u64,
    limite: usize,
) -> Result<ResumenSync, ErrorOutbox>
where
    A: AlmacenOutbox + ?Sized,
    T: Transmisor + ?Sized,
{
    let pendientes = almacen.pendientes(limite)?;
    let mut resumen = ResumenSync::default();

    for entrada in &pendientes {
        match transmisor.enviar(&entrada.sobre) {
            ResultadoEnvio::Confirmado => {
                almacen.purgar(&entrada.nonce)?;
                resumen.confirmados += 1;
            }
            ResultadoEnvio::Rechazado(_) => {
                almacen.marcar_rechazado(&entrada.nonce)?;
                resumen.rechazados += 1;
            }
            ResultadoEnvio::FalloRed => {
                almacen.registrar_intento(&entrada.nonce, ahora_ms)?;
                resumen.corte_por_red = true;
                break;
            }
        }
    }

    resumen.pendientes_restantes = almacen.pendientes(limite)?.len();
    Ok(resumen)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbox::entrada::{EntradaOutbox, EstadoEntrada};
    use std::cell::RefCell;

    /// Almacén en memoria que imita la semántica del adaptador SQLCipher.
    #[derive(Default)]
    struct AlmacenMemoria {
        entradas: RefCell<Vec<EntradaOutbox>>,
    }

    impl AlmacenMemoria {
        fn con(entradas: Vec<EntradaOutbox>) -> Self {
            Self {
                entradas: RefCell::new(entradas),
            }
        }
        fn buscar(&self, nonce: &str) -> Option<EntradaOutbox> {
            self.entradas
                .borrow()
                .iter()
                .find(|e| e.nonce == nonce)
                .cloned()
        }
    }

    impl AlmacenOutbox for AlmacenMemoria {
        fn encolar(&self, entrada: &EntradaOutbox) -> Result<(), ErrorOutbox> {
            let mut v = self.entradas.borrow_mut();
            if !v.iter().any(|e| e.nonce == entrada.nonce) {
                v.push(entrada.clone());
            }
            Ok(())
        }
        fn pendientes(&self, limite: usize) -> Result<Vec<EntradaOutbox>, ErrorOutbox> {
            Ok(self
                .entradas
                .borrow()
                .iter()
                .filter(|e| e.estado == EstadoEntrada::Pendiente)
                .take(limite)
                .cloned()
                .collect())
        }
        fn purgar(&self, nonce: &str) -> Result<(), ErrorOutbox> {
            self.entradas.borrow_mut().retain(|e| e.nonce != nonce);
            Ok(())
        }
        fn marcar_rechazado(&self, nonce: &str) -> Result<(), ErrorOutbox> {
            for e in self.entradas.borrow_mut().iter_mut() {
                if e.nonce == nonce {
                    e.estado = EstadoEntrada::Rechazado;
                }
            }
            Ok(())
        }
        fn registrar_intento(&self, nonce: &str, ahora_ms: u64) -> Result<(), ErrorOutbox> {
            for e in self.entradas.borrow_mut().iter_mut() {
                if e.nonce == nonce {
                    e.intentos += 1;
                    e.actualizado_en_ms = ahora_ms;
                }
            }
            Ok(())
        }
    }

    /// Transmisor con respuestas programadas; registra los bytes que recibe para
    /// comprobar que se reenvía el sobre intacto (sin re-firmar).
    struct TransmisorGuion {
        respuestas: RefCell<Vec<ResultadoEnvio>>,
        recibidos: RefCell<Vec<Vec<u8>>>,
    }

    impl TransmisorGuion {
        fn nuevo(respuestas: Vec<ResultadoEnvio>) -> Self {
            Self {
                respuestas: RefCell::new(respuestas),
                recibidos: RefCell::new(Vec::new()),
            }
        }
    }

    impl Transmisor for TransmisorGuion {
        fn enviar(&self, sobre: &[u8]) -> ResultadoEnvio {
            self.recibidos.borrow_mut().push(sobre.to_vec());
            if self.respuestas.borrow().is_empty() {
                return ResultadoEnvio::FalloRed;
            }
            self.respuestas.borrow_mut().remove(0)
        }
    }

    fn entrada(nonce: &str, sobre: &[u8]) -> EntradaOutbox {
        EntradaOutbox::nueva(nonce, sobre.to_vec(), 1_000)
    }

    #[test]
    fn ack_purga_la_entrada_de_la_cola() {
        let almacen = AlmacenMemoria::con(vec![entrada("n1", b"sobre-1")]);
        let tx = TransmisorGuion::nuevo(vec![ResultadoEnvio::Confirmado]);

        let resumen = sincronizar(&almacen, &tx, 2_000, 100).unwrap();

        assert_eq!(resumen.confirmados, 1);
        assert_eq!(resumen.pendientes_restantes, 0);
        assert!(almacen.buscar("n1").is_none(), "el ACK debe purgar la entrada");
    }

    #[test]
    fn red_caida_conserva_la_entrada_y_corta_el_ciclo() {
        let almacen = AlmacenMemoria::con(vec![
            entrada("n1", b"sobre-1"),
            entrada("n2", b"sobre-2"),
        ]);
        let tx = TransmisorGuion::nuevo(vec![ResultadoEnvio::FalloRed]);

        let resumen = sincronizar(&almacen, &tx, 2_000, 100).unwrap();

        assert!(resumen.corte_por_red);
        assert_eq!(resumen.confirmados, 0);
        assert_eq!(resumen.pendientes_restantes, 2, "nada se entregó");
        let n1 = almacen.buscar("n1").unwrap();
        assert_eq!(n1.intentos, 1, "se registró el intento fallido");
        assert_eq!(n1.estado, EstadoEntrada::Pendiente, "sigue pendiente");
        // El ciclo se cortó: n2 ni siquiera se intentó.
        assert_eq!(tx.recibidos.borrow().len(), 1);
    }

    #[test]
    fn rechazo_permanente_aparca_la_entrada() {
        let almacen = AlmacenMemoria::con(vec![entrada("n1", b"sobre-1")]);
        let tx = TransmisorGuion::nuevo(vec![ResultadoEnvio::Rechazado("firma inválida".into())]);

        let resumen = sincronizar(&almacen, &tx, 2_000, 100).unwrap();

        assert_eq!(resumen.rechazados, 1);
        assert_eq!(resumen.pendientes_restantes, 0);
        assert_eq!(
            almacen.buscar("n1").unwrap().estado,
            EstadoEntrada::Rechazado,
            "la entrada se aparca, no se purga ni se reintenta"
        );
    }

    #[test]
    fn reintento_no_modifica_el_sobre_firmado() {
        // Primera sincronización con red caída, segunda con ACK: en ambas el
        // transmisor debe recibir exactamente los mismos bytes (sin re-firmado).
        let almacen = AlmacenMemoria::con(vec![entrada("n1", b"sobre-firmado-original")]);
        let tx = TransmisorGuion::nuevo(vec![ResultadoEnvio::FalloRed]);
        sincronizar(&almacen, &tx, 2_000, 100).unwrap();

        let tx2 = TransmisorGuion::nuevo(vec![ResultadoEnvio::Confirmado]);
        sincronizar(&almacen, &tx2, 3_000, 100).unwrap();

        assert_eq!(tx.recibidos.borrow()[0], b"sobre-firmado-original");
        assert_eq!(tx2.recibidos.borrow()[0], b"sobre-firmado-original");
        assert!(almacen.buscar("n1").is_none());
    }

    #[test]
    fn varios_acks_purgan_todo_y_respetan_el_limite() {
        let almacen = AlmacenMemoria::con(vec![
            entrada("n1", b"a"),
            entrada("n2", b"b"),
            entrada("n3", b"c"),
        ]);
        let tx = TransmisorGuion::nuevo(vec![
            ResultadoEnvio::Confirmado,
            ResultadoEnvio::Confirmado,
        ]);

        // Límite de 2: solo se drenan dos en este ciclo.
        let resumen = sincronizar(&almacen, &tx, 2_000, 2).unwrap();

        assert_eq!(resumen.confirmados, 2);
        assert_eq!(resumen.pendientes_restantes, 1);
    }
}
