// SEC-27 — Saneamiento de metadatos del documento antes de su publicación,
// portado al navegador desde `cliente-magistrado/crates/seguridad/src/saneamiento.rs`
// (misma lógica pura texto→texto). Se aplica en la consola del juez a los campos
// de texto libre de la sentencia ANTES de firmarla, de modo que ningún metadato
// de autor, dispositivo, IP, sesión o ubicación viaje en el documento.
//
// `sanear` elimina las cinco clases (líneas etiquetadas y valores incrustados) y
// `auditar` reinspecciona el resultado para permitir a la capa de emisión FALLAR
// CERRADO: si tras sanear aún se detecta algo, la sentencia no se firma ni envía.

export type ClaseMetadato = "autor" | "dispositivo" | "IP" | "sesión" | "ubicación";

// Orden estable de las clases (equivalente al BTreeSet del original en Rust) para
// que los informes de la UI sean deterministas.
const ORDEN: ClaseMetadato[] = ["autor", "dispositivo", "IP", "sesión", "ubicación"];

/** Marcador con el que se sustituye un metadato incrustado en el cuerpo. */
const REDACTADO = "[redactado]";

/** Valores concretos que el cliente conoce y debe borrar aunque estén en el cuerpo. */
export interface ContextoEmision {
  autor?: string;
  dispositivo?: string;
  sesion?: string;
}

export interface ResultadoSaneamiento {
  texto: string;
  removidos: ClaseMetadato[];
}

// --- Expresiones regulares (equivalentes a las del original) ---------------
// El flag `g` es necesario para replace/match múltiples.
const RE_IPV4 = /\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/g;
const RE_IPV6 = /(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{1,4}|::(?:[A-Fa-f0-9]{1,4}:?){1,7}/g;
const RE_MAC = /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g;
const RE_GPS = /[-+]?\d{1,3}\.\d{3,}\s*,\s*[-+]?\d{1,3}\.\d{3,}/g;

/** Elimina del documento las cinco clases de metadatos antes de su publicación. */
export function sanear(texto: string, contexto: ContextoEmision = {}): ResultadoSaneamiento {
  const clases = new Set<ClaseMetadato>();

  // 1. Eliminar líneas etiquetadas completas (clave: valor).
  const cuerpo: string[] = [];
  for (const linea of texto.split("\n")) {
    const clase = claseDeLineaEtiquetada(linea);
    if (clase) clases.add(clase);
    else cuerpo.push(linea);
  }
  let t = cuerpo.join("\n");

  // 2. Redactar metadatos incrustados en el cuerpo. El orden importa: las MAC se
  //    redactan antes que IPv6, pues ambos usan ':' y una MAC encaja en IPv6.
  t = redactarCon(t, RE_MAC, "dispositivo", clases, () => true);
  t = redactarCon(t, RE_IPV4, "IP", clases, octetosValidos);
  t = redactarCon(t, RE_IPV6, "IP", clases, () => true);
  t = redactarCon(t, RE_GPS, "ubicación", clases, () => true);

  // 3. Redactar los valores concretos del contexto de emisión.
  t = redactarContexto(t, contexto, clases);

  // 4. Normalizar (sin líneas en blanco sobrantes).
  return { texto: normalizar(t), removidos: ordenar(clases) };
}

/** Reinspecciona un texto y devuelve las clases que aún detecta (vacío = limpio). */
export function auditar(texto: string): ClaseMetadato[] {
  const clases = new Set<ClaseMetadato>();
  for (const linea of texto.split("\n")) {
    const clase = claseDeLineaEtiquetada(linea);
    if (clase) clases.add(clase);
  }
  if (reprobar(RE_MAC, texto)) clases.add("dispositivo");
  if (hayIp(texto)) clases.add("IP");
  if (reprobar(RE_GPS, texto)) clases.add("ubicación");
  return ordenar(clases);
}

// --- Detección y redacción -------------------------------------------------

function redactarCon(
  texto: string,
  re: RegExp,
  clase: ClaseMetadato,
  clases: Set<ClaseMetadato>,
  acepta: (coincidencia: string) => boolean,
): string {
  let hubo = false;
  const salida = texto.replace(re, (coincidencia) => {
    if (acepta(coincidencia)) {
      hubo = true;
      return REDACTADO;
    }
    return coincidencia;
  });
  if (hubo) clases.add(clase);
  return salida;
}

function redactarContexto(texto: string, ctx: ContextoEmision, clases: Set<ClaseMetadato>): string {
  let t = texto;
  const pares: [string | undefined, ClaseMetadato][] = [
    [ctx.autor, "autor"],
    [ctx.dispositivo, "dispositivo"],
    [ctx.sesion, "sesión"],
  ];
  for (const [valor, clase] of pares) {
    if (valor && valor.trim() !== "" && t.includes(valor)) {
      t = t.split(valor).join(REDACTADO);
      clases.add(clase);
    }
  }
  return t;
}

function hayIp(texto: string): boolean {
  const ipv4 = texto.match(RE_IPV4);
  if (ipv4 && ipv4.some(octetosValidos)) return true;
  return reprobar(RE_IPV6, texto);
}

/** true si el patrón encuentra al menos una coincidencia (regex con flag `g`). */
function reprobar(re: RegExp, texto: string): boolean {
  re.lastIndex = 0;
  return re.test(texto);
}

/** Valida que cada octeto de una IPv4 candidata esté en 0..=255. */
function octetosValidos(candidata: string): boolean {
  return candidata.split(".").every((o) => {
    const n = Number(o);
    return Number.isInteger(n) && n >= 0 && n <= 255;
  });
}

// --- Líneas etiquetadas ----------------------------------------------------

const ETIQUETAS: Record<ClaseMetadato, string[]> = {
  autor: ["autor", "juez", "magistrado", "firmante", "ponente"],
  dispositivo: ["dispositivo", "equipo", "host", "hostname", "mac", "imei", "serie", "número de serie", "numero de serie"],
  IP: ["ip", "dirección ip", "direccion ip", "ipv4", "ipv6", "dirección", "direccion"],
  sesión: ["sesión", "sesion", "session", "token", "token de sesión", "token de sesion"],
  ubicación: ["ubicación", "ubicacion", "localización", "localizacion", "gps", "coordenadas", "latitud", "longitud", "lat", "long"],
};

function claseDeLineaEtiquetada(linea: string): ClaseMetadato | null {
  const recortada = linea.replace(/^\s+/, "");
  const pos = recortada.search(/[:=]/);
  if (pos < 0) return null;
  const etiqueta = recortada.slice(0, pos).trim().toLowerCase();
  for (const clase of ORDEN) {
    if (ETIQUETAS[clase].includes(etiqueta)) return clase;
  }
  return null;
}

// --- Normalización ---------------------------------------------------------

function normalizar(texto: string): string {
  const salida: string[] = [];
  let enBlancoPrevio = false;
  for (const linea of texto.split("\n")) {
    const l = linea.replace(/\s+$/, "");
    const vacia = l.trim() === "";
    if (vacia && enBlancoPrevio) continue;
    enBlancoPrevio = vacia;
    salida.push(l);
  }
  return salida.join("\n").trim();
}

function ordenar(clases: Set<ClaseMetadato>): ClaseMetadato[] {
  return ORDEN.filter((c) => clases.has(c));
}
