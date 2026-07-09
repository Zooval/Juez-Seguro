// Consola del AUDITOR: consulta el registro de eventos con filtros (SEC-20) y
// muestra la referencia pseudónima (SEC-19). No puede provisionar, juzgar ni
// gestionar causas. La revelación de identidad real exige el quórum k-de-n
// (SEC-15), que ocurre en la ceremonia de auditores, no en esta consola.

import { postAutenticado, ErrorAPI } from "../api";
import { aviso, campo, el, limpiar, tarjeta } from "../ui";

interface Evento {
  marca: string;
  tipo: string;
  sujeto: string;
  estado_validacion?: string;
}

export function consolaAuditor(app: HTMLElement): void {
  const tipo = campo("Tipo de evento (opcional)", { placeholder: "p. ej. cambio_rol, sesion.iniciada" });
  const desde = campo("Desde (opcional)", { type: "datetime-local" });
  const hasta = campo("Hasta (opcional)", { type: "datetime-local" });
  const boton = el("button", { className: "btn", textContent: "Consultar registro" });
  const resultados = el("div", { className: "tabla-wrap" });

  const seccion = tarjeta("Consulta de auditoría", [
    el("p", {
      className: "ayuda",
      textContent: "Los eventos muestran una referencia protegida en lugar del nombre; la identidad real solo puede revelarse con la aprobación conjunta del cuerpo de auditores.",
    }),
    tipo.fila,
    el("div", { className: "fila-doble" }, [desde.fila, hasta.fila]),
    boton,
    resultados,
  ]);

  boton.addEventListener("click", async () => {
    boton.disabled = true;
    limpiar(resultados);
    resultados.append(el("p", { className: "cargando", textContent: "Consultando…" }));
    try {
      const filtro: Record<string, string> = {};
      if (tipo.input.value.trim()) filtro.tipo = tipo.input.value.trim();
      if (desde.input.value) filtro.desde = new Date(desde.input.value).toISOString();
      if (hasta.input.value) filtro.hasta = new Date(hasta.input.value).toISOString();
      const eventos = await postAutenticado<Evento[]>("/auditoria", { filtro });
      limpiar(resultados);
      resultados.append(tabla(eventos ?? []));
    } catch (e) {
      limpiar(resultados);
      const err = e as ErrorAPI;
      aviso(seccion, err.estado === 403 ? "Solo el rol auditor puede consultar los logs." : `Error (${err.message}).`, "error");
    } finally {
      boton.disabled = false;
    }
  });

  app.append(seccion);
}

function tabla(eventos: Evento[]): HTMLElement {
  if (eventos.length === 0) return el("p", { className: "vacio", textContent: "Sin eventos para el filtro." });
  const t = el("table", { className: "tabla" });
  t.append(
    el("thead", {}, [
      el("tr", {}, [th("Fecha"), th("Tipo"), th("Referencia"), th("Estado")]),
    ]),
  );
  const cuerpo = el("tbody");
  for (const ev of eventos) {
    cuerpo.append(
      el("tr", {}, [
        td(new Date(ev.marca).toLocaleString()),
        td(ev.tipo),
        td(ev.sujeto),
        td(ev.estado_validacion ?? "—"),
      ]),
    );
  }
  t.append(cuerpo);
  return t;
}

function th(t: string): HTMLElement {
  return el("th", { textContent: t });
}
function td(t: string): HTMLElement {
  return el("td", { textContent: t });
}
