// Consola del ADMINISTRADOR: provisiona cuentas y les asigna rol (RF-01), y
// muestra el punto de entrada de la gobernanza multifirma (SEC-30). No juzga ni
// audita: separación de funciones.

import { postAutenticado, ErrorAPI } from "../api";
import { aviso, campo, el, selector, tarjeta } from "../ui";

interface RespProvision {
  identificador: string;
  rol: string;
  estado: string;
}

export function consolaAdmin(app: HTMLElement): void {
  const alta = campo("Correo institucional", {
    type: "email",
    placeholder: "usuario@dominio-institucional",
  });
  const rol = selector("Rol", [
    { valor: "juez", texto: "Juez — revisa y sentencia sus causas" },
    { valor: "secretario", texto: "Secretario — ingresa causas y sortea" },
    { valor: "auditor", texto: "Auditor — consulta el registro de eventos" },
    { valor: "administrador", texto: "Administrador — provisiona cuentas" },
  ]);
  const nivel = selector("Habilitación de reserva (solo si es juez)", [
    { valor: "1", texto: "Reservado — causas públicas y reservadas" },
    { valor: "2", texto: "Secreto — cualquier causa, incluidas secretas" },
    { valor: "0", texto: "Público — solo causas públicas" },
  ]);
  const botonAlta = el("button", { className: "btn", textContent: "Provisionar cuenta" });

  const seccion = tarjeta("Provisionar cuenta y asignar rol", [
    el("p", {
      className: "ayuda",
      textContent:
        "Aquí se AUTORIZA: se inscribe la cuenta en el Padrón judicial con su rol. La cuenta debe existir además en el directorio institucional (Entra ID), que es quien AUTENTICA: sin ambas mitades el acceso se deniega. El alta y el cambio de rol quedan auditados.",
    }),
    alta.fila,
    rol.fila,
    nivel.fila,
    el("p", {
      className: "nota",
      textContent:
        "La habilitación del juez define hasta qué nivel de reserva puede conocer (SEC-06) y en qué sorteos participa. Los cuatro roles son fijos por diseño (separación de funciones); ninguna cuenta acumula dos roles.",
    }),
    botonAlta,
  ]);

  botonAlta.addEventListener("click", async () => {
    const identificador = alta.input.value.trim();
    if (!identificador) {
      aviso(seccion, "Ingresa el correo de la cuenta.", "error");
      return;
    }
    botonAlta.disabled = true;
    try {
      const cuerpo: Record<string, unknown> = { identificador, rol: rol.input.value };
      if (rol.input.value === "juez") cuerpo.nivel = Number(nivel.input.value);
      const r = await postAutenticado<RespProvision>("/usuarios", cuerpo);
      aviso(seccion, `Cuenta ${r.identificador} provisionada como ${r.rol}.`, "ok");
      alta.input.value = "";
    } catch (e) {
      const err = e as ErrorAPI;
      aviso(seccion, mensajeAmable(err), "error");
    } finally {
      botonAlta.disabled = false;
    }
  });

  const gobernanza = tarjeta("Cambios críticos (multifirma)", [
    el("p", {
      className: "ayuda",
      textContent:
        "Desactivar el anonimato, el cifrado o la inmutabilidad de la auditoría requiere la aprobación de varios responsables (m-de-n). Ninguna persona, ni siquiera un administrador, puede hacerlo en solitario.",
    }),
    el("p", { className: "nota", textContent: "La ceremonia de aprobación se realiza fuera de línea; esta consola solo la registra." }),
  ]);

  app.append(seccion, gobernanza);
}

function mensajeAmable(err: ErrorAPI): string {
  if (err.estado === 403) return "No autorizado: tu rol no puede provisionar cuentas.";
  if (err.estado === 400) return "Datos inválidos: revisa el correo y el rol.";
  return `No se pudo provisionar (${err.message}).`;
}
