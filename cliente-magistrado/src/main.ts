import { invoke } from "@tauri-apps/api/core";

type VistaSesion = { activa: boolean; sujeto: string };

const $ = (id: string) => document.getElementById(id);

function mostrarResultado(texto: string, error = false) {
  const el = $("resultado");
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
  if (estado.activa) {
    const s = $("txt-sujeto");
    if (s) s.textContent = estado.sujeto;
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

window.addEventListener("DOMContentLoaded", () => {
  $("btn-iniciar")?.addEventListener("click", iniciarSesion);
  $("btn-cerrar")?.addEventListener("click", cerrarSesion);
  $("btn-firmar")?.addEventListener("click", firmarFallo);
  refrescarEstado();
});
