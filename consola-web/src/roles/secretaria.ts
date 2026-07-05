// Consola de SECRETARÍA: da de alta una causa penal y la asigna a un juez POR
// SORTEO (el secretario no juzga ni elige juez). Separación de funciones.

import { postAutenticado, ErrorAPI } from "../api";
import { areaTexto, aviso, campo, el, selector, tarjeta } from "../ui";

interface RespExpediente {
  id: string;
  numero: string;
  juez_asignado: string;
  estado: string;
}

export function consolaSecretaria(app: HTMLElement): void {
  const numero = campo("Número de causa", { placeholder: "2026-00123" });
  const procesado = campo("Procesado", { placeholder: "Iniciales / referencia reservada" });
  const fiscalia = campo("Fiscalía", { placeholder: "Fiscal a cargo" });
  const hechos = areaTexto("Hechos", { rows: 4, placeholder: "Relación de los hechos de la causa" });
  const nivel = selector("Nivel de reserva", [
    { valor: "1", texto: "Reservado" },
    { valor: "2", texto: "Secreto" },
    { valor: "0", texto: "Público" },
  ]);
  const boton = el("button", { className: "btn", textContent: "Crear y sortear juez" });

  const seccion = tarjeta("Nueva causa penal", [
    el("p", {
      className: "ayuda",
      textContent: "Al crear la causa, el sistema sortea criptográficamente al juez entre los habilitados para el nivel. El secretario no elige.",
    }),
    numero.fila,
    procesado.fila,
    fiscalia.fila,
    hechos.fila,
    nivel.fila,
    boton,
  ]);

  boton.addEventListener("click", async () => {
    if (!numero.input.value.trim() || !procesado.input.value.trim()) {
      aviso(seccion, "El número de causa y el procesado son obligatorios.", "error");
      return;
    }
    boton.disabled = true;
    try {
      const r = await postAutenticado<RespExpediente>("/expedientes", {
        numero: numero.input.value.trim(),
        tipo: "penal",
        fiscalia: fiscalia.input.value.trim(),
        procesado: procesado.input.value.trim(),
        hechos: hechos.input.value.trim(),
        nivel: Number(nivel.input.value),
      });
      aviso(seccion, `Causa ${r.numero} creada (${r.id}) y asignada por sorteo.`, "ok");
      numero.input.value = "";
      procesado.input.value = "";
      fiscalia.input.value = "";
      hechos.input.value = "";
    } catch (e) {
      const err = e as ErrorAPI;
      if (err.estado === 409) aviso(seccion, "No hay jueces habilitados para ese nivel, o la causa ya existe.", "error");
      else if (err.estado === 403) aviso(seccion, "No autorizado: tu rol no puede gestionar causas.", "error");
      else aviso(seccion, `No se pudo crear la causa (${err.message}).`, "error");
    } finally {
      boton.disabled = false;
    }
  });

  app.append(seccion);
}
