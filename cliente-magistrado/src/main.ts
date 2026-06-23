import { invoke } from "@tauri-apps/api/core";

type VistaSesion = { activa: boolean; sujeto: string };
type RespuestaEmision = {
  nonce: string;
  encolado: boolean;
  transmitido: boolean;
  detalle: string;
  metadatos_removidos: string[];
};
type VistaSaneamiento = { texto: string; removidos: string[] };
type VistaResumen = {
  confirmados: number;
  rechazados: number;
  pendientes_restantes: number;
  corte_por_red: boolean;
};

const $ = (id: string) => document.getElementById(id);

function mostrarResultado(texto: string, error = false) {
  const el = $("resultado");
  if (el) {
    el.textContent = texto;
    el.classList.toggle("error", error);
  }
}

function mostrarOutbox(texto: string, error = false) {
  const el = $("resultado-outbox");
  if (el) {
    el.textContent = texto;
    el.classList.toggle("error", error);
  }
}

// Refleja en la UI si hay sesión activa: muestra el panel de sesión y habilita la
// firma; si no, bloquea la acción crítica (SEC-03).
async function refrescarEstado() {
  const estado = await invoke<VistaSesion>("estado_sesion");
  $("panel-login")?.classList.toggle("oculto", estado.activa);
  $("panel-sesion")?.classList.toggle("oculto", !estado.activa);
  ($("btn-firmar") as HTMLButtonElement | null)?.toggleAttribute("disabled", !estado.activa);
  ($("btn-emitir") as HTMLButtonElement | null)?.toggleAttribute("disabled", !estado.activa);
  if (estado.activa) {
    const s = $("txt-sujeto");
    if (s) s.textContent = estado.sujeto;
  }
  await refrescarPendientes();
}

// SEC-29: refleja cuántos sobres siguen en la cola local cifrada.
async function refrescarPendientes() {
  try {
    const n = await invoke<number>("pendientes_outbox");
    const el = $("txt-pendientes");
    if (el) el.textContent = String(n);
  } catch (e) {
    const el = $("txt-pendientes");
    if (el) el.textContent = "no disponible";
  }
}

async function iniciarSesion() {
  const sujeto = ($("entrada-sujeto") as HTMLInputElement)?.value ?? "";
  try {
    const clavePublica = await invoke<string>("iniciar_sesion", { sujeto });
    const c = $("txt-clave");
    if (c) c.textContent = clavePublica;
    mostrarResultado("Sesión iniciada. Identidad generada localmente.");
  } catch (e) {
    mostrarResultado(`No se pudo iniciar sesión: ${e}`, true);
  }
  await refrescarEstado();
}

async function cerrarSesion() {
  await invoke("cerrar_sesion");
  mostrarResultado("Sesión cerrada. La clave privada se purgó de memoria.");
  await refrescarEstado();
}

async function firmarFallo() {
  const documento = ($("entrada-fallo") as HTMLTextAreaElement)?.value ?? "";
  try {
    const firma = await invoke<string>("firmar_fallo", { documento });
    mostrarResultado(`Fallo firmado.\n\nFirma (hex):\n${firma}`);
  } catch (e) {
    // SEC-03: si no hay sesión o expiró, el backend lo impide.
    mostrarResultado(`Acción impedida: ${e}`, true);
    await refrescarEstado();
  }
}

// SEC-29: emite el fallo. Siempre queda encolado cifrado; si hay red, se transmite.
async function emitirFallo() {
  const documento = ($("entrada-fallo") as HTMLTextAreaElement)?.value ?? "";
  try {
    const r = await invoke<RespuestaEmision>("emitir_fallo", { documento });
    const estado = r.transmitido ? "Transmitido al backend." : "Encolado cifrado (pendiente).";
    const meta =
      r.metadatos_removidos.length > 0
        ? `\nMetadatos eliminados: ${r.metadatos_removidos.join(", ")}.`
        : "\nSin metadatos que eliminar.";
    mostrarResultado(`Fallo emitido.\nNonce: ${r.nonce}\n${estado}${meta}\n${r.detalle}`);
  } catch (e) {
    mostrarResultado(`Acción impedida: ${e}`, true);
    await refrescarEstado();
  }
  await refrescarPendientes();
}

// SEC-27: muestra qué metadatos se eliminarán y el texto publicable resultante.
async function revisarMetadatos() {
  const documento = ($("entrada-fallo") as HTMLTextAreaElement)?.value ?? "";
  try {
    const r = await invoke<VistaSaneamiento>("previsualizar_saneamiento", { documento });
    const resumen =
      r.removidos.length > 0
        ? `Se eliminarán metadatos de: ${r.removidos.join(", ")}.`
        : "No se detectaron metadatos que eliminar.";
    mostrarResultado(`${resumen}\n\nTexto a publicar:\n${r.texto}`);
  } catch (e) {
    mostrarResultado(`No se pudo revisar: ${e}`, true);
  }
}

// SEC-29: reintenta la cola tras restaurarse la red.
async function sincronizarOutbox() {
  try {
    const r = await invoke<VistaResumen>("sincronizar_outbox");
    const lineas = [
      `Confirmados (purgados): ${r.confirmados}`,
      `Rechazados: ${r.rechazados}`,
      `Pendientes restantes: ${r.pendientes_restantes}`,
    ];
    if (r.corte_por_red) lineas.push("La red dejó de responder; se reintentará más tarde.");
    mostrarOutbox(lineas.join("\n"));
  } catch (e) {
    mostrarOutbox(`No se pudo sincronizar: ${e}`, true);
  }
  await refrescarPendientes();
}

window.addEventListener("DOMContentLoaded", () => {
  $("btn-iniciar")?.addEventListener("click", iniciarSesion);
  $("btn-cerrar")?.addEventListener("click", cerrarSesion);
  $("btn-firmar")?.addEventListener("click", firmarFallo);
  $("btn-emitir")?.addEventListener("click", emitirFallo);
  $("btn-revisar")?.addEventListener("click", revisarMetadatos);
  $("btn-sincronizar")?.addEventListener("click", sincronizarOutbox);
  refrescarEstado();
});
