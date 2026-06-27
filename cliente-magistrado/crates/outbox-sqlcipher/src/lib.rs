//! SEC-29 — Adaptador SQLCipher del Patrón Outbox.
//!
//! Implementa el puerto [`seguridad::outbox::AlmacenOutbox`] sobre una base
//! SQLite cifrada con SQLCipher (clave maestra de 256 bits en bruto, sin KDF).
//! El cifrado es transparente y cubre **toda** la base —filas, índices y marcas
//! de tiempo— de modo que un atacante con acceso al disco del cliente no obtiene
//! ni el documento ni los metadatos de emisión.
//!
//! Regla §7.2: no se implementa criptografía propia; el cifrado lo provee
//! SQLCipher (OpenSSL) compilado desde fuente. Regla §7.4: este es un adaptador
//! de borde; la lógica del patrón vive en la crate `seguridad`.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::Connection;
use zeroize::Zeroize;

use seguridad::outbox::{AlmacenOutbox, ClaveOutbox, EntradaOutbox, ErrorOutbox, EstadoEntrada};

/// Cola local cifrada respaldada por SQLite + SQLCipher.
///
/// La conexión se protege con un `Mutex`, por lo que el tipo es `Send + Sync` y
/// puede compartirse entre el hilo de la UI y el hilo de sincronización.
pub struct OutboxSqlCipher {
    conexion: Mutex<Connection>,
}

impl OutboxSqlCipher {
    /// Abre (o crea) la cola en `ruta`, descifrándola con `clave`. Verifica que
    /// la clave es correcta antes de operar y asegura el esquema.
    ///
    /// Si el archivo existe y la clave no corresponde, SQLCipher no puede leer la
    /// cabecera y la apertura falla con [`ErrorOutbox::Almacen`].
    pub fn abrir(ruta: &Path, clave: &ClaveOutbox) -> Result<Self, ErrorOutbox> {
        let conexion = Connection::open(ruta).map_err(err)?;
        Self::configurar(&conexion, clave)?;
        Self::asegurar_esquema(&conexion)?;
        Ok(Self {
            conexion: Mutex::new(conexion),
        })
    }

    /// Abre una cola en memoria (solo pruebas y diagnósticos): no persiste, pero
    /// ejercita la misma ruta de cifrado de SQLCipher.
    pub fn en_memoria(clave: &ClaveOutbox) -> Result<Self, ErrorOutbox> {
        let conexion = Connection::open_in_memory().map_err(err)?;
        Self::configurar(&conexion, clave)?;
        Self::asegurar_esquema(&conexion)?;
        Ok(Self {
            conexion: Mutex::new(conexion),
        })
    }

    /// Aplica la clave de cifrado y verifica que descifra la base. La clave se
    /// pasa en forma de clave en bruto (`x'...'`), evitando la derivación por
    /// contraseña; la cadena hexadecimal se purga de memoria tras usarse (SEC-11).
    fn configurar(conexion: &Connection, clave: &ClaveOutbox) -> Result<(), ErrorOutbox> {
        clave
            .con_hex(|hex| {
                let mut sql = format!("PRAGMA key = \"x'{hex}'\";");
                let resultado = conexion.execute_batch(&sql);
                sql.zeroize();
                resultado
            })
            .map_err(err)?;

        // Endurecimiento: SQLCipher con HMAC de página por defecto. Una lectura de
        // la tabla maestra fuerza el descifrado y delata de inmediato una clave
        // incorrecta o un archivo corrupto.
        conexion
            .query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
            .map_err(|_| {
                ErrorOutbox::Almacen(
                    "no se pudo descifrar la cola local: clave incorrecta o archivo corrupto"
                        .to_string(),
                )
            })?;
        Ok(())
    }

    fn asegurar_esquema(conexion: &Connection) -> Result<(), ErrorOutbox> {
        conexion
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS outbox (
                    nonce             TEXT    PRIMARY KEY,
                    sobre             BLOB    NOT NULL,
                    estado            TEXT    NOT NULL,
                    intentos          INTEGER NOT NULL DEFAULT 0,
                    encolado_en_ms    INTEGER NOT NULL,
                    actualizado_en_ms INTEGER NOT NULL
                );
                 CREATE INDEX IF NOT EXISTS idx_outbox_pendientes
                    ON outbox (estado, encolado_en_ms);",
            )
            .map_err(err)
    }
}

impl AlmacenOutbox for OutboxSqlCipher {
    fn encolar(&self, entrada: &EntradaOutbox) -> Result<(), ErrorOutbox> {
        let conexion = self.conexion.lock().map_err(envenenado)?;
        // ON CONFLICT DO NOTHING: reencolar el mismo nonce no duplica ni pisa una
        // entrega en curso (idempotencia anti-replay).
        conexion
            .execute(
                "INSERT INTO outbox
                    (nonce, sobre, estado, intentos, encolado_en_ms, actualizado_en_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(nonce) DO NOTHING",
                rusqlite::params![
                    entrada.nonce,
                    entrada.sobre,
                    entrada.estado.como_texto(),
                    entrada.intentos,
                    entrada.encolado_en_ms,
                    entrada.actualizado_en_ms,
                ],
            )
            .map(|_| ())
            .map_err(err)
    }

    fn pendientes(&self, limite: usize) -> Result<Vec<EntradaOutbox>, ErrorOutbox> {
        let conexion = self.conexion.lock().map_err(envenenado)?;
        let mut consulta = conexion
            .prepare(
                "SELECT nonce, sobre, estado, intentos, encolado_en_ms, actualizado_en_ms
                 FROM outbox
                 WHERE estado = 'pendiente'
                 ORDER BY encolado_en_ms ASC, nonce ASC
                 LIMIT ?1",
            )
            .map_err(err)?;

        let filas = consulta
            .query_map([limite as i64], |fila| {
                Ok((
                    fila.get::<_, String>(0)?,
                    fila.get::<_, Vec<u8>>(1)?,
                    fila.get::<_, String>(2)?,
                    fila.get::<_, i64>(3)?,
                    fila.get::<_, i64>(4)?,
                    fila.get::<_, i64>(5)?,
                ))
            })
            .map_err(err)?;

        let mut entradas = Vec::new();
        for fila in filas {
            let (nonce, sobre, estado, intentos, encolado, actualizado) = fila.map_err(err)?;
            entradas.push(EntradaOutbox {
                nonce,
                sobre,
                estado: EstadoEntrada::desde_texto(&estado)?,
                intentos: intentos as u32,
                encolado_en_ms: encolado as u64,
                actualizado_en_ms: actualizado as u64,
            });
        }
        Ok(entradas)
    }

    fn purgar(&self, nonce: &str) -> Result<(), ErrorOutbox> {
        let conexion = self.conexion.lock().map_err(envenenado)?;
        conexion
            .execute("DELETE FROM outbox WHERE nonce = ?1", [nonce])
            .map(|_| ())
            .map_err(err)
    }

    fn marcar_rechazado(&self, nonce: &str) -> Result<(), ErrorOutbox> {
        let conexion = self.conexion.lock().map_err(envenenado)?;
        conexion
            .execute(
                "UPDATE outbox SET estado = 'rechazado' WHERE nonce = ?1",
                [nonce],
            )
            .map(|_| ())
            .map_err(err)
    }

    fn registrar_intento(&self, nonce: &str, ahora_ms: u64) -> Result<(), ErrorOutbox> {
        let conexion = self.conexion.lock().map_err(envenenado)?;
        conexion
            .execute(
                "UPDATE outbox
                 SET intentos = intentos + 1, actualizado_en_ms = ?2
                 WHERE nonce = ?1",
                rusqlite::params![nonce, ahora_ms as i64],
            )
            .map(|_| ())
            .map_err(err)
    }
}

/// Traduce un error de rusqlite a [`ErrorOutbox`] sin filtrar material sensible
/// (el texto de SQLite describe la operación, no el contenido de los sobres).
fn err(e: rusqlite::Error) -> ErrorOutbox {
    ErrorOutbox::Almacen(e.to_string())
}

/// Un `Mutex` envenenado (otro hilo entró en pánico sosteniéndolo) se reporta
/// como fallo del almacén en lugar de propagar el pánico.
fn envenenado<T>(_: std::sync::PoisonError<T>) -> ErrorOutbox {
    ErrorOutbox::Almacen("la cola local quedó en estado inconsistente".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use seguridad::outbox::{sincronizar, ResultadoEnvio, Transmisor};
    use std::cell::RefCell;
    use std::path::PathBuf;
    use tempfile::tempdir;

    fn clave_fija(b: u8) -> ClaveOutbox {
        ClaveOutbox::desde_bytes([b; seguridad::outbox::LONGITUD_CLAVE])
    }

    fn entrada(nonce: &str, sobre: &[u8]) -> EntradaOutbox {
        EntradaOutbox::nueva(nonce, sobre.to_vec(), 1_000)
    }

    #[test]
    fn encolar_y_listar_pendientes_en_orden() {
        let outbox = OutboxSqlCipher::en_memoria(&clave_fija(0x11)).unwrap();
        outbox.encolar(&entrada("n1", b"sobre-1")).unwrap();
        // n2 encolado más tarde: debe salir después de n1.
        let mut e2 = entrada("n2", b"sobre-2");
        e2.encolado_en_ms = 2_000;
        outbox.encolar(&e2).unwrap();

        let pendientes = outbox.pendientes(10).unwrap();
        assert_eq!(pendientes.len(), 2);
        assert_eq!(pendientes[0].nonce, "n1");
        assert_eq!(pendientes[0].sobre, b"sobre-1");
        assert_eq!(pendientes[1].nonce, "n2");
    }

    #[test]
    fn encolar_es_idempotente_por_nonce() {
        let outbox = OutboxSqlCipher::en_memoria(&clave_fija(0x22)).unwrap();
        outbox.encolar(&entrada("n1", b"original")).unwrap();
        // Reencolar el mismo nonce con otro contenido no debe duplicar ni pisar.
        outbox.encolar(&entrada("n1", b"intruso")).unwrap();

        let pendientes = outbox.pendientes(10).unwrap();
        assert_eq!(pendientes.len(), 1);
        assert_eq!(pendientes[0].sobre, b"original");
    }

    #[test]
    fn purgar_elimina_la_entrada() {
        let outbox = OutboxSqlCipher::en_memoria(&clave_fija(0x33)).unwrap();
        outbox.encolar(&entrada("n1", b"x")).unwrap();
        outbox.purgar("n1").unwrap();
        assert!(outbox.pendientes(10).unwrap().is_empty());
    }

    #[test]
    fn marcar_rechazado_lo_saca_de_pendientes() {
        let outbox = OutboxSqlCipher::en_memoria(&clave_fija(0x44)).unwrap();
        outbox.encolar(&entrada("n1", b"x")).unwrap();
        outbox.marcar_rechazado("n1").unwrap();
        assert!(outbox.pendientes(10).unwrap().is_empty());
    }

    #[test]
    fn registrar_intento_incrementa_el_contador() {
        let outbox = OutboxSqlCipher::en_memoria(&clave_fija(0x55)).unwrap();
        outbox.encolar(&entrada("n1", b"x")).unwrap();
        outbox.registrar_intento("n1", 9_000).unwrap();
        outbox.registrar_intento("n1", 9_500).unwrap();

        let p = outbox.pendientes(10).unwrap();
        assert_eq!(p[0].intentos, 2);
        assert_eq!(p[0].actualizado_en_ms, 9_500);
    }

    #[test]
    fn la_cola_persiste_entre_aperturas_con_la_clave_correcta() {
        let dir = tempdir().unwrap();
        let ruta: PathBuf = dir.path().join("outbox.db");
        let clave = clave_fija(0x66);
        {
            let outbox = OutboxSqlCipher::abrir(&ruta, &clave).unwrap();
            outbox
                .encolar(&entrada("n1", b"sobre-persistente"))
                .unwrap();
        } // se cierra al salir de ámbito
          // Reapertura: simula reiniciar el cliente durante un corte de red.
        let reabierto = OutboxSqlCipher::abrir(&ruta, &clave).unwrap();
        let p = reabierto.pendientes(10).unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].sobre, b"sobre-persistente");
    }

    #[test]
    fn una_clave_incorrecta_no_puede_abrir_la_cola() {
        let dir = tempdir().unwrap();
        let ruta = dir.path().join("outbox.db");
        {
            let outbox = OutboxSqlCipher::abrir(&ruta, &clave_fija(0x77)).unwrap();
            outbox.encolar(&entrada("n1", b"secreto")).unwrap();
        }
        let intento = OutboxSqlCipher::abrir(&ruta, &clave_fija(0x88));
        assert!(
            intento.is_err(),
            "con otra clave SQLCipher no debe descifrar la cola"
        );
    }

    #[test]
    fn el_documento_no_aparece_en_claro_en_el_archivo() {
        let dir = tempdir().unwrap();
        let ruta = dir.path().join("outbox.db");
        let marcador = b"MARCADOR-CONFIDENCIAL-DEL-FALLO";
        {
            let outbox = OutboxSqlCipher::abrir(&ruta, &clave_fija(0x99)).unwrap();
            outbox.encolar(&entrada("n1", marcador)).unwrap();
        }
        let bytes = std::fs::read(&ruta).unwrap();
        assert!(
            !contiene(&bytes, marcador),
            "el contenido del sobre no debe quedar en claro en disco (cifrado en reposo)"
        );
        // Y la cabecera SQLite estándar tampoco está: SQLCipher cifra desde el byte 0.
        assert!(
            !bytes.starts_with(b"SQLite format 3\0"),
            "una base SQLCipher no debe exponer la cabecera de SQLite en claro"
        );
    }

    #[test]
    fn sincronizar_drena_la_cola_sqlcipher() {
        // Comprueba que el adaptador real satisface al orquestador puro: tras un
        // ACK simulado, la entrada queda purgada de la base cifrada.
        struct TxOk(RefCell<usize>);
        impl Transmisor for TxOk {
            fn enviar(&self, _sobre: &[u8]) -> ResultadoEnvio {
                *self.0.borrow_mut() += 1;
                ResultadoEnvio::Confirmado
            }
        }
        let outbox = OutboxSqlCipher::en_memoria(&clave_fija(0xAA)).unwrap();
        outbox.encolar(&entrada("n1", b"a")).unwrap();
        outbox.encolar(&entrada("n2", b"b")).unwrap();

        let tx = TxOk(RefCell::new(0));
        let resumen = sincronizar(&outbox, &tx, 5_000, 100).unwrap();

        assert_eq!(resumen.confirmados, 2);
        assert_eq!(resumen.pendientes_restantes, 0);
        assert_eq!(*tx.0.borrow(), 2);
        assert!(outbox.pendientes(10).unwrap().is_empty());
    }

    fn contiene(heno: &[u8], aguja: &[u8]) -> bool {
        heno.windows(aguja.len()).any(|v| v == aguja)
    }
}
