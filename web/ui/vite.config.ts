/// <reference types="vitest/config" />
import path from "node:path";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// La build finisce in web/dist, che viene incorporata nel binario Go
// (web/embed.go): un "go build" funziona senza Node.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { "@": path.resolve(import.meta.dirname, "./src") },
  },
  build: {
    outDir: "../dist",
    emptyOutDir: true,
    // Niente sourcemap nel binario: raddoppierebbero il peso dell'embed.
    sourcemap: false,
    // L'editor (React Flow) è un import dinamico: finisce in un chunk a parte
    // e si scarica solo aprendo un workflow.
    chunkSizeWarningLimit: 1400,
  },
  server: {
    // In sviluppo l'API e il login SSO restano sul server Go.
    proxy: { "/api": "http://127.0.0.1:8080", "/auth": "http://127.0.0.1:8080" },
  },
  test: {
    environment: "node",
    include: ["src/**/*.test.ts"],
    setupFiles: ["src/test/setup.ts"],
  },
});
