import { defineConfig } from "vite";

// Consola institucional (todas las superficies por rol). App estática servida
// por nginx detrás del borde TLS, bajo la ruta /app/. La URL de la API (gateway)
// se inyecta en build con VITE_API_URL; por defecto la misma origin en `/api`
// (así lo enruta Caddy: sin CORS entre superficies).
export default defineConfig({
  base: "/app/",
  build: { outDir: "dist" },
});
