// Enrutador de la consola institucional. Tras el login OIDC, pregunta al gateway
// el rol de la sesión (/mi-perfil) y monta la consola correspondiente. Cada rol
// ve SOLO su superficie (separación de funciones, SEC-01): el backend es siempre
// la autoridad; esto es únicamente la experiencia de usuario.

import { capturarSesionDelFragmento, cerrarSesion, ErrorAPI, irALogin, postAutenticado, sesionActual } from "./api";
import { el, limpiar } from "./ui";
import { consolaAdmin } from "./roles/admin";
import { consolaSecretaria } from "./roles/secretaria";
import { consolaJuez } from "./roles/juez";
import { consolaAuditor } from "./roles/auditor";

interface Perfil {
  sujeto: string;
  rol: string;
}

const NOMBRE_ROL: Record<string, string> = {
  administrador: "Administración",
  secretario: "Secretaría",
  juez: "Despacho del juez",
  auditor: "Auditoría",
};

async function iniciar(): Promise<void> {
  capturarSesionDelFragmento();
  const app = document.getElementById("app") as HTMLElement;

  if (!sesionActual()) {
    mostrarLogin(app);
    return;
  }

  limpiar(app);
  app.append(el("p", { className: "cargando", textContent: "Verificando credencial…" }));
  try {
    const perfil = await postAutenticado<Perfil>("/mi-perfil", {});
    montarConsola(app, perfil);
  } catch (e) {
    const err = e as ErrorAPI;
    // Sesión inválida/expirada o cuenta sin rol: se cierra y se vuelve al login.
    cerrarSesion();
    mostrarLogin(app, err.estado === 403 ? "Tu cuenta no tiene un rol asignado. Contacta al administrador." : undefined);
  }
}

function mostrarLogin(app: HTMLElement, motivo?: string): void {
  const subtitulo = document.getElementById("subtitulo");
  if (subtitulo) subtitulo.textContent = "Acceso institucional";
  ocultarSesion();
  limpiar(app);

  const boton = el("button", { className: "btn btn-grande", textContent: "Ingresar con cuenta institucional" });
  boton.addEventListener("click", () => irALogin());

  // Cambio de contraseña: lo gestiona el proveedor de identidad institucional
  // (esta plataforma nunca conoce ni almacena contraseñas). El enlace lleva al
  // autoservicio del proveedor; el restablecimiento lo atiende el administrador.
  const cambiar = el("a", {
    className: "enlace",
    textContent: "Cambiar mi contraseña",
    href: "https://mysignins.microsoft.com/security-info/password/change",
    target: "_blank",
    rel: "noopener noreferrer",
  });

  const caja = el("section", { className: "login" }, [
    el("h1", { textContent: "Acceso a la plataforma judicial" }),
    el("p", {
      className: "ayuda",
      textContent: "Inicia sesión con tu cuenta institucional. El sistema te llevará a la consola correspondiente a tu función.",
    }),
    ...(motivo ? [el("p", { className: "aviso aviso-error", textContent: motivo })] : []),
    boton,
    el("p", { className: "nota" }, [
      "¿Olvidaste tu contraseña o no puedes ingresar? Comunícate con el administrador del sistema. ",
      cambiar,
    ]),
  ]);
  app.append(caja);
}

function montarConsola(app: HTMLElement, perfil: Perfil): void {
  limpiar(app);
  mostrarSesion(perfil);
  const subtitulo = document.getElementById("subtitulo");
  if (subtitulo) subtitulo.textContent = NOMBRE_ROL[perfil.rol] ?? "Consola";

  switch (perfil.rol) {
    case "administrador":
      consolaAdmin(app);
      break;
    case "secretario":
      consolaSecretaria(app);
      break;
    case "juez":
      void consolaJuez(app);
      break;
    case "auditor":
      consolaAuditor(app);
      break;
    default:
      app.append(el("p", { className: "vacio", textContent: `Rol no reconocido: ${perfil.rol}.` }));
  }
}

function mostrarSesion(perfil: Perfil): void {
  const box = document.getElementById("sesion-box");
  const sujeto = document.getElementById("sesion-sujeto");
  const rol = document.getElementById("sesion-rol");
  const salir = document.getElementById("btn-salir");
  if (!box || !sujeto || !rol || !salir) return;
  box.hidden = false;
  sujeto.textContent = perfil.sujeto;
  rol.textContent = NOMBRE_ROL[perfil.rol] ?? perfil.rol;
  salir.addEventListener("click", () => {
    cerrarSesion();
    window.location.reload();
  });
}

function ocultarSesion(): void {
  const box = document.getElementById("sesion-box");
  if (box) box.hidden = true;
}

void iniciar();
