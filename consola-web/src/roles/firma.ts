// W3 — Firma de la sentencia EN EL NAVEGADOR (SEC-13/15/16/27).
//
// Reemplaza al cliente Tauri de alta seguridad para jueces que operan por web
// (fuera del país, protección de testigos). La firma se hace con @noble/ed25519
// sobre el documento serializado; el sobre resultante es idéntico en la alambre
// al que produce `cmd/firmar`, de modo que el validador lo verifica sin cambios.
//
// LÍMITE HONESTO (documentado, no simulado): sin el protocolo DKG/FROST completo
// en el navegador, esta firma es de UNA sola clave (la clave del tribunal), no
// una firma de umbral k-de-n. El validador la acepta porque comprueba una firma
// ed25519 estándar contra `TRIBUNAL_CLAVE_PUBLICA`; por eso la clave privada que
// se cargue aquí debe corresponder a esa clave pública configurada en el gateway.
// La clave vive SOLO en memoria de la pestaña: nunca se persiste (ni localStorage
// ni IndexedDB), se pierde al recargar. El anonimato del juez lo da el diseño del
// documento (sin identidad) + el saneamiento SEC-27, no el secreto de esta clave.

import * as ed from "@noble/ed25519";

// --- Tipos del documento (espejo de internal/contracts/sentencia_penal.go) ---

export type Veredicto = "culpable" | "absuelto";
export type TipoPena = "privativa_libertad" | "multa" | "mixta";

export interface Pena {
  tipo: TipoPena;
  duracion_meses?: number;
  multa_centavos?: number;
  detalle?: string;
}

export interface SentenciaPenal {
  numero_expediente: string;
  fecha: string; // RFC3339
  veredicto: Veredicto;
  considerandos: string;
  normas_aplicadas?: string[];
  pena?: Pena;
  motivo_absolucion?: string;
}

// --- Sobre en la alambre (espejo de internal/contracts/sobre_fallo.go) -------

export interface SobreFallo {
  nonce: string; // UUIDv7
  emitido_en: string; // RFC3339
  documento_cifrado: string; // base64 estándar
  firma_grupo: string; // base64 estándar (ed25519, 64 bytes)
  clave_publica_tribunal: string; // base64 estándar (ed25519, 32 bytes)
}

// --- Clave del juez (en memoria de la sesión) --------------------------------

export interface ClaveJuez {
  seed: Uint8Array; // 32 bytes (semilla privada ed25519)
  publicaHex: string; // 64 hex; debe coincidir con TRIBUNAL_CLAVE_PUBLICA
}

let claveEnMemoria: ClaveJuez | null = null;

/** Devuelve la clave cargada en esta sesión, o null si aún no se ha cargado. */
export function claveActual(): ClaveJuez | null {
  return claveEnMemoria;
}

/** Olvida la clave (al cerrar sesión o a petición del juez). */
export function olvidarClave(): void {
  if (claveEnMemoria) claveEnMemoria.seed.fill(0);
  claveEnMemoria = null;
}

/** Carga una semilla ed25519 (32 bytes en hex) y deriva su clave pública. */
export async function cargarClaveDesdeHex(hex: string): Promise<ClaveJuez> {
  const seed = hexABytes(hex.trim());
  if (seed.length !== 32) {
    throw new Error("la semilla debe medir 32 bytes (64 caracteres hexadecimales)");
  }
  const publica = await ed.getPublicKeyAsync(seed);
  claveEnMemoria = { seed, publicaHex: bytesAHex(publica) };
  return claveEnMemoria;
}

/**
 * Genera una clave de demostración nueva. Devuelve la semilla en hex para que el
 * operador la guarde de forma segura y fije su parte pública como
 * TRIBUNAL_CLAVE_PUBLICA en el gateway. Solo para preparar el entorno de demo:
 * en producción la clave proviene de la ceremonia fundacional.
 */
export async function generarClaveDemo(): Promise<{ clave: ClaveJuez; seedHex: string }> {
  const seed = ed.utils.randomPrivateKey();
  const publica = await ed.getPublicKeyAsync(seed);
  claveEnMemoria = { seed, publicaHex: bytesAHex(publica) };
  return { clave: claveEnMemoria, seedHex: bytesAHex(seed) };
}

// --- Firma -------------------------------------------------------------------

/**
 * Firma una sentencia y arma el SobreFallo listo para POST /fallos. El documento
 * firmado son exactamente los bytes que se envían como `documento_cifrado`, de
 * modo que el validador verifica la misma secuencia que se firmó.
 */
export async function firmarSentencia(sentencia: SentenciaPenal, clave: ClaveJuez): Promise<SobreFallo> {
  const documento = new TextEncoder().encode(JSON.stringify(sentencia));
  const firma = await ed.signAsync(documento, clave.seed);
  const publica = await ed.getPublicKeyAsync(clave.seed);
  return {
    nonce: uuidv7(),
    emitido_en: new Date().toISOString(),
    documento_cifrado: base64(documento),
    firma_grupo: base64(firma),
    clave_publica_tribunal: base64(publica),
  };
}

// --- Utilidades de codificación ----------------------------------------------

function hexABytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || /[^0-9a-fA-F]/.test(hex)) {
    throw new Error("la semilla debe ser hexadecimal");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesAHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** base64 ESTÁNDAR (con +/ y padding), como el []byte→JSON de Go. */
function base64(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

/**
 * UUIDv7 (SEC-23): 48 bits de milisegundos Unix + versión/variante + aleatorio.
 * El backend deriva de él una marca temporal ordenable e inmutable.
 */
function uuidv7(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  const ms = Date.now();
  b[0] = (ms / 2 ** 40) & 0xff;
  b[1] = (ms / 2 ** 32) & 0xff;
  b[2] = (ms / 2 ** 24) & 0xff;
  b[3] = (ms / 2 ** 16) & 0xff;
  b[4] = (ms / 2 ** 8) & 0xff;
  b[5] = ms & 0xff;
  b[6] = (b[6] & 0x0f) | 0x70; // versión 7
  b[8] = (b[8] & 0x3f) | 0x80; // variante RFC 4122
  const h = bytesAHex(b);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
