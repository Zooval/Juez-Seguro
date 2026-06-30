import { defineConfig } from "vite";

// Portal público de consulta: app estática servida por nginx en producción.
// La URL del backend de consulta se inyecta en build con VITE_API_URL
// (por defecto, la persistencia local en :8081).
export default defineConfig({
  build: { outDir: "dist" },
});
