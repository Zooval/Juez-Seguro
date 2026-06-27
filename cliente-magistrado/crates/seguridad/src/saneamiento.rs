//! SEC-27 — Saneamiento de metadatos del documento antes de su publicación.
//!
//! Criterio de aceptación:
//! > Dado un documento judicial generado, cuando sea procesado para publicación,
//! > entonces la aplicación debe eliminar metadatos de autor, dispositivo, IP,
//! > sesión y ubicación antes del almacenamiento.
//!
//! Lógica pura (regla §7.4): texto de entrada → texto saneado, sin I/O. Aporta
//! dos garantías:
//! 1. [`sanear`] elimina las cinco clases de metadatos ([`ClaseMetadato`]) tanto
//!    en líneas etiquetadas (`Autor:`, `IP:`, …) como incrustadas en el cuerpo
//!    (direcciones IP, MAC, coordenadas) y los valores concretos del contexto de
//!    emisión (identidad del magistrado, sesión, dispositivo).
//! 2. [`auditar`] vuelve a inspeccionar un texto y reporta cualquier metadato
//!    residual, lo que permite a la capa de emisión **fallar cerrado**: si tras
//!    sanear aún se detecta algo, el documento no se almacena ni publica.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex::{Captures, Regex};

/// Marcador con el que se sustituye un metadato incrustado en el cuerpo.
const REDACTADO: &str = "[redactado]";

/// Las cinco clases de metadatos que SEC-27 obliga a eliminar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClaseMetadato {
    Autor,
    Dispositivo,
    Ip,
    Sesion,
    Ubicacion,
}

impl ClaseMetadato {
    /// Nombre legible de la clase, para informes en la UI y auditoría.
    pub fn como_texto(self) -> &'static str {
        match self {
            ClaseMetadato::Autor => "autor",
            ClaseMetadato::Dispositivo => "dispositivo",
            ClaseMetadato::Ip => "IP",
            ClaseMetadato::Sesion => "sesión",
            ClaseMetadato::Ubicacion => "ubicación",
        }
    }
}

/// Valores concretos que el cliente conoce y que deben borrarse del documento
/// aunque aparezcan incrustados en el texto libre (defensa en profundidad).
#[derive(Debug, Default, Clone)]
pub struct ContextoEmision {
    /// Identificador del magistrado (rompe el anonimato si se filtra).
    pub autor: Option<String>,
    /// Identificador del equipo/dispositivo emisor.
    pub dispositivo: Option<String>,
    /// Identificador de la sesión.
    pub sesion: Option<String>,
}

impl ContextoEmision {
    /// Contexto que solo conoce la identidad del autor (caso típico del cliente).
    pub fn del_autor(autor: impl Into<String>) -> Self {
        Self {
            autor: Some(autor.into()),
            ..Self::default()
        }
    }
}

/// Resultado del saneamiento: el texto publicable y las clases efectivamente
/// detectadas y eliminadas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultadoSaneamiento {
    pub texto: String,
    pub removidos: Vec<ClaseMetadato>,
}

/// Elimina del documento las cinco clases de metadatos antes de su publicación.
pub fn sanear(texto: &str, contexto: &ContextoEmision) -> ResultadoSaneamiento {
    let mut clases: BTreeSet<ClaseMetadato> = BTreeSet::new();

    // 1. Eliminar líneas etiquetadas como metadato completas (clave: valor).
    let mut cuerpo: Vec<&str> = Vec::new();
    for linea in texto.lines() {
        match clase_de_linea_etiquetada(linea) {
            Some(clase) => {
                clases.insert(clase);
            }
            None => cuerpo.push(linea),
        }
    }
    let mut texto = cuerpo.join("\n");

    // 2. Redactar metadatos incrustados en el cuerpo (IP, MAC, coordenadas).
    texto = redactar_patrones(&texto, &mut clases);

    // 3. Redactar los valores concretos del contexto de emisión.
    redactar_contexto(&mut texto, contexto, &mut clases);

    // 4. Normalizar el texto resultante (sin líneas en blanco sobrantes).
    ResultadoSaneamiento {
        texto: normalizar(&texto),
        removidos: clases.into_iter().collect(),
    }
}

/// Inspecciona un texto y devuelve las clases de metadatos que aún detecta (por
/// etiqueta o por patrón). Un resultado vacío significa que está limpio.
pub fn auditar(texto: &str) -> Vec<ClaseMetadato> {
    let mut clases: BTreeSet<ClaseMetadato> = BTreeSet::new();
    for linea in texto.lines() {
        if let Some(clase) = clase_de_linea_etiquetada(linea) {
            clases.insert(clase);
        }
    }
    if hay_mac(texto) {
        clases.insert(ClaseMetadato::Dispositivo);
    }
    if hay_ip(texto) {
        clases.insert(ClaseMetadato::Ip);
    }
    if hay_gps(texto) {
        clases.insert(ClaseMetadato::Ubicacion);
    }
    clases.into_iter().collect()
}

// --- Detección y redacción de patrones ------------------------------------

fn redactar_patrones(texto: &str, clases: &mut BTreeSet<ClaseMetadato>) -> String {
    // El orden importa: las MAC se redactan antes que IPv6, pues ambos usan ':'
    // y una MAC encaja en el patrón laxo de IPv6.
    let mut t = redactar_con(texto, re_mac(), ClaseMetadato::Dispositivo, clases, |_| {
        true
    });
    t = redactar_con(&t, re_ipv4(), ClaseMetadato::Ip, clases, octetos_validos);
    t = redactar_con(&t, re_ipv6(), ClaseMetadato::Ip, clases, |_| true);
    t = redactar_con(&t, re_gps(), ClaseMetadato::Ubicacion, clases, |_| true);
    t
}

/// Reemplaza por [`REDACTADO`] cada coincidencia de `re` que supere `acepta`, y
/// registra la `clase` si hubo al menos una.
fn redactar_con(
    texto: &str,
    re: &Regex,
    clase: ClaseMetadato,
    clases: &mut BTreeSet<ClaseMetadato>,
    acepta: impl Fn(&str) -> bool,
) -> String {
    let mut hubo = false;
    let salida = re.replace_all(texto, |c: &Captures| {
        let coincidencia = &c[0];
        if acepta(coincidencia) {
            hubo = true;
            REDACTADO.to_string()
        } else {
            coincidencia.to_string()
        }
    });
    if hubo {
        clases.insert(clase);
    }
    salida.into_owned()
}

fn redactar_contexto(
    texto: &mut String,
    ctx: &ContextoEmision,
    clases: &mut BTreeSet<ClaseMetadato>,
) {
    for (valor, clase) in [
        (&ctx.autor, ClaseMetadato::Autor),
        (&ctx.dispositivo, ClaseMetadato::Dispositivo),
        (&ctx.sesion, ClaseMetadato::Sesion),
    ] {
        if let Some(v) = valor {
            if !v.trim().is_empty() && texto.contains(v.as_str()) {
                *texto = texto.replace(v.as_str(), REDACTADO);
                clases.insert(clase);
            }
        }
    }
}

fn hay_ip(texto: &str) -> bool {
    re_ipv4()
        .find_iter(texto)
        .any(|m| octetos_validos(m.as_str()))
        || re_ipv6().is_match(texto)
}

fn hay_mac(texto: &str) -> bool {
    re_mac().is_match(texto)
}

fn hay_gps(texto: &str) -> bool {
    re_gps().is_match(texto)
}

/// Valida que cada octeto de una IPv4 candidata esté en 0..=255, descartando
/// falsos positivos como números de versión o fechas con puntos.
fn octetos_validos(candidata: &str) -> bool {
    candidata
        .split('.')
        .all(|o| o.parse::<u16>().map(|n| n <= 255).unwrap_or(false))
}

// --- Líneas etiquetadas ----------------------------------------------------

/// Si la línea es del tipo `Etiqueta: valor` (o `Etiqueta = valor`) y la
/// etiqueta corresponde a una clase de metadato, la devuelve.
fn clase_de_linea_etiquetada(linea: &str) -> Option<ClaseMetadato> {
    let recortada = linea.trim_start();
    let pos = recortada.find([':', '='])?;
    let etiqueta = recortada[..pos].trim().to_lowercase();
    clase_de_etiqueta(&etiqueta)
}

fn clase_de_etiqueta(etiqueta: &str) -> Option<ClaseMetadato> {
    const AUTOR: &[&str] = &["autor", "juez", "magistrado", "firmante", "ponente"];
    const DISPOSITIVO: &[&str] = &[
        "dispositivo",
        "equipo",
        "host",
        "hostname",
        "mac",
        "imei",
        "serie",
        "número de serie",
        "numero de serie",
    ];
    const IP: &[&str] = &[
        "ip",
        "dirección ip",
        "direccion ip",
        "ipv4",
        "ipv6",
        "dirección",
        "direccion",
    ];
    const SESION: &[&str] = &[
        "sesión",
        "sesion",
        "session",
        "token",
        "token de sesión",
        "token de sesion",
    ];
    const UBICACION: &[&str] = &[
        "ubicación",
        "ubicacion",
        "localización",
        "localizacion",
        "gps",
        "coordenadas",
        "latitud",
        "longitud",
        "lat",
        "long",
    ];

    if AUTOR.contains(&etiqueta) {
        Some(ClaseMetadato::Autor)
    } else if DISPOSITIVO.contains(&etiqueta) {
        Some(ClaseMetadato::Dispositivo)
    } else if IP.contains(&etiqueta) {
        Some(ClaseMetadato::Ip)
    } else if SESION.contains(&etiqueta) {
        Some(ClaseMetadato::Sesion)
    } else if UBICACION.contains(&etiqueta) {
        Some(ClaseMetadato::Ubicacion)
    } else {
        None
    }
}

// --- Normalización ---------------------------------------------------------

/// Recorta espacios al final de cada línea y colapsa secuencias de líneas en
/// blanco (que pudieron quedar al eliminar metadatos) a una sola.
fn normalizar(texto: &str) -> String {
    let mut salida: Vec<&str> = Vec::new();
    let mut en_blanco_previo = false;
    for linea in texto.lines() {
        let l = linea.trim_end();
        let vacia = l.trim().is_empty();
        if vacia && en_blanco_previo {
            continue;
        }
        en_blanco_previo = vacia;
        salida.push(l);
    }
    salida.join("\n").trim().to_string()
}

// --- Expresiones regulares (compiladas una sola vez) -----------------------

fn re_ipv4() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b").unwrap())
}

fn re_ipv6() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    // Patrón laxo: dos o más grupos hex separados por ':', o forma comprimida '::'.
    R.get_or_init(|| {
        Regex::new(r"(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{1,4}|::(?:[A-Fa-f0-9]{1,4}:?){1,7}")
            .unwrap()
    })
}

fn re_mac() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b").unwrap())
}

fn re_gps() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    // Par de coordenadas decimales con al menos 3 decimales (evita "1.5, 2.5").
    R.get_or_init(|| Regex::new(r"[-+]?\d{1,3}\.\d{3,}\s*,\s*[-+]?\d{1,3}\.\d{3,}").unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clases(r: &ResultadoSaneamiento) -> Vec<&'static str> {
        r.removidos.iter().map(|c| c.como_texto()).collect()
    }

    #[test]
    fn elimina_lineas_etiquetadas_de_las_cinco_clases() {
        let doc = "Autor: Jueza Azul\n\
                   Dispositivo: laptop-tribunal-07\n\
                   IP: 10.0.0.5\n\
                   Sesión: 018f-7-abcd\n\
                   Ubicación: Quito, sede norte\n\
                   RESOLUCION 042/2026: ha lugar al recurso.";
        let r = sanear(doc, &ContextoEmision::default());
        assert_eq!(r.texto, "RESOLUCION 042/2026: ha lugar al recurso.");
        assert_eq!(
            clases(&r),
            vec!["autor", "dispositivo", "IP", "sesión", "ubicación"]
        );
        assert!(auditar(&r.texto).is_empty(), "no deben quedar metadatos");
    }

    #[test]
    fn redacta_ip_mac_y_coordenadas_incrustadas() {
        let doc = "El equipo 00:1A:2B:3C:4D:5E en 192.168.1.20 \
                   ubicado en -0.18065, -78.46784 emitió el fallo.";
        let r = sanear(doc, &ContextoEmision::default());
        assert!(r.texto.contains(REDACTADO));
        assert!(!r.texto.contains("192.168.1.20"));
        assert!(!r.texto.contains("00:1A:2B:3C:4D:5E"));
        assert!(!r.texto.contains("-0.18065"));
        assert!(r.removidos.contains(&ClaseMetadato::Ip));
        assert!(r.removidos.contains(&ClaseMetadato::Dispositivo));
        assert!(r.removidos.contains(&ClaseMetadato::Ubicacion));
        assert!(auditar(&r.texto).is_empty());
    }

    #[test]
    fn redacta_la_identidad_del_autor_aunque_este_en_el_cuerpo() {
        let doc = "Yo, juez.azul@tribunal, resuelvo ha lugar.";
        let r = sanear(doc, &ContextoEmision::del_autor("juez.azul@tribunal"));
        assert!(!r.texto.contains("juez.azul@tribunal"));
        assert_eq!(clases(&r), vec!["autor"]);
    }

    #[test]
    fn no_redacta_fechas_ni_numeros_de_resolucion() {
        // "2026.06.21" tiene un octeto > 255; "042/2026" no es IP.
        let doc = "RESOLUCION 042/2026 con fecha 2026.06.21: ha lugar.";
        let r = sanear(doc, &ContextoEmision::default());
        assert_eq!(r.texto, doc, "el contenido legítimo no debe alterarse");
        assert!(r.removidos.is_empty());
    }

    #[test]
    fn un_documento_sin_metadatos_no_cambia() {
        let doc = "RESOLUCION 042/2026: ha lugar al recurso de apelación.";
        let r = sanear(doc, &ContextoEmision::del_autor("juez.azul@tribunal"));
        assert_eq!(r.texto, doc);
        assert!(r.removidos.is_empty());
        assert!(auditar(doc).is_empty());
    }

    #[test]
    fn auditar_detecta_metadatos_residuales() {
        assert_eq!(auditar("contacto en 8.8.8.8"), vec![ClaseMetadato::Ip]);
        assert_eq!(
            auditar("MAC: 00-11-22-33-44-55"),
            vec![ClaseMetadato::Dispositivo]
        );
    }

    #[test]
    fn colapsa_lineas_en_blanco_tras_remover_metadatos() {
        let doc = "Autor: X\n\nRESOLUCION: ha lugar.\n\nIP: 1.2.3.4\n";
        let r = sanear(doc, &ContextoEmision::default());
        assert_eq!(r.texto, "RESOLUCION: ha lugar.");
    }
}
