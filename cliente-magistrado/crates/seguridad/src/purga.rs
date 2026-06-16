//! SEC-11 — Purga de claves y datos sensibles de la memoria volátil.
//!
//! Criterio de aceptación:
//! > Dado un proceso de firma finalizado, cuando se complete la operación,
//! > entonces la clave privada debe eliminarse de la memoria volátil. Dada una
//! > interrupción del cliente, cuando ocurra durante la firma, entonces los
//! > datos sensibles deben purgarse de los registros inmediatos.
//!
//! La clave de firma (`frost_ed25519::SigningKey`) ya implementa
//! `ZeroizeOnDrop`, por lo que se sobreescribe en memoria al destruirse el
//! [`crate::claves::ParDeClaves`]. Este módulo aporta el mecanismo para el
//! *resto* de material efímero de la firma (nonces, hashes del mensaje, copias
//! serializadas) mediante un guardián RAII que purga su contenido tanto al
//! completar la operación como durante una interrupción: `Drop` se ejecuta
//! también mientras se desenrolla la pila por un `panic`, garantizando el
//! borrado ante cortes inesperados del cliente.

use zeroize::Zeroize;

/// Guardián que sobreescribe con ceros un dato sensible cuando sale de ámbito.
///
/// Garantiza el borrado en los tres escenarios de SEC-11: al finalizar la
/// operación (drop normal), al purgar explícitamente con [`Sensible::purgar`], y
/// ante una interrupción durante la firma (drop durante el desenrollado por
/// `panic`).
pub struct Sensible<T: Zeroize> {
    dato: T,
}

impl<T: Zeroize> Sensible<T> {
    /// Envuelve un dato sensible bajo la garantía de purga.
    pub fn nuevo(dato: T) -> Self {
        Self { dato }
    }

    /// Acceso de solo lectura al dato mientras vive el guardián.
    pub fn ver(&self) -> &T {
        &self.dato
    }

    /// Acceso mutable, p. ej. para que la rutina de firma rellene el buffer.
    pub fn ver_mut(&mut self) -> &mut T {
        &mut self.dato
    }

    /// Purga explícitamente el contenido en cuanto la operación deja de
    /// necesitarlo, sin esperar al final del ámbito (SEC-11: al completarse la
    /// firma). Idempotente: volver a invocarla mantiene el dato en ceros.
    pub fn purgar(&mut self) {
        self.dato.zeroize();
    }
}

impl<T: Zeroize> Drop for Sensible<T> {
    fn drop(&mut self) {
        self.dato.zeroize();
    }
}

/// Ejecuta `operacion` sobre un dato sensible y garantiza su purga al terminar,
/// incluso si `operacion` aborta por `panic` (interrupción durante la firma):
/// el guardián se destruye durante el desenrollado de la pila.
pub fn con_sensible<T, R, F>(dato: T, operacion: F) -> R
where
    T: Zeroize,
    F: FnOnce(&mut Sensible<T>) -> R,
{
    let mut sensible = Sensible::nuevo(dato);
    operacion(&mut sensible)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;

    /// Dato sensible de prueba que registra cuándo se purga, permitiendo
    /// verificar el borrado de forma sólida (sin leer memoria ya liberada).
    struct Espia(Rc<Cell<bool>>);
    impl Zeroize for Espia {
        fn zeroize(&mut self) {
            self.0.set(true);
        }
    }

    #[test]
    fn purgar_deja_el_buffer_en_ceros() {
        let mut clave_simulada = Sensible::nuevo([0xABu8; 32]);
        clave_simulada.purgar();
        assert!(
            clave_simulada.ver().iter().all(|&b| b == 0),
            "el material sensible debe quedar en ceros tras purgar"
        );
    }

    #[test]
    fn drop_purga_automaticamente_al_completar() {
        let purgado = Rc::new(Cell::new(false));
        {
            let _guardia = Sensible::nuevo(Espia(purgado.clone()));
            assert!(!purgado.get(), "aún no debe purgarse dentro del ámbito");
        }
        assert!(
            purgado.get(),
            "al salir del ámbito la clave debe eliminarse de memoria"
        );
    }

    #[test]
    fn purga_ante_interrupcion_durante_la_firma() {
        let purgado = Rc::new(Cell::new(false));
        let bandera = purgado.clone();

        let resultado = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guardia = Sensible::nuevo(Espia(bandera));
            panic!("interrupción simulada durante la firma");
        }));

        assert!(resultado.is_err(), "el panic debió propagarse");
        assert!(
            purgado.get(),
            "ante una interrupción, los datos sensibles deben purgarse igualmente"
        );
    }

    #[test]
    fn con_sensible_purga_tras_completar_la_operacion() {
        let purgado = Rc::new(Cell::new(false));
        let longitud = con_sensible(Espia(purgado.clone()), |_sensible| 7);
        assert_eq!(longitud, 7, "debe devolver el resultado de la operación");
        assert!(purgado.get(), "debe purgar al terminar la operación");
    }
}
