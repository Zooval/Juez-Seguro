import { invoke } from "@tauri-apps/api/core";

function mostrar(texto: string) {
  const el = document.querySelector("#resultado");
  if (el) el.textContent = texto;
}

// SEC-09: pide al núcleo que verifique la fuente de entropía del sistema.
async function verificarEntropia() {
  try {
    await invoke("verificar_entropia");
    mostrar("✅ SEC-09: la fuente de entropía está disponible y sana.");
  } catch (e) {
    mostrar(`❌ SEC-09: entropía insuficiente → ${e}`);
  }
}

// SEC-08/11: genera el par de claves localmente y muestra la pública para el
// Padrón. La privada nunca sale del cliente y se purga de memoria.
async function generarClaves() {
  try {
    const publica = await invoke<string>("generar_par_de_claves");
    mostrar(
      `✅ SEC-08/11: par generado.\n\nClave pública (hex) para registrar en el Padrón:\n${publica}\n\n(La clave privada nunca salió del cliente y se purgó de memoria.)`,
    );
  } catch (e) {
    mostrar(`❌ SEC-08: ${e}`);
  }
}

window.addEventListener("DOMContentLoaded", () => {
  document.querySelector("#btn-entropia")?.addEventListener("click", verificarEntropia);
  document.querySelector("#btn-claves")?.addEventListener("click", generarClaves);
});
