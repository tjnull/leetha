import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import path from "path";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
  build: {
    outDir: "../src/leetha/ui/web/dist",
    emptyOutDir: true,
    chunkSizeWarningLimit: 300,
  },
  server: {
    fs: { allow: [__dirname, path.resolve(__dirname, "../docs/images")] },
    proxy: {
      "/api": "http://localhost:8080",
      "/health": "http://localhost:8080",
      "/ws": { target: "ws://localhost:8080", ws: true },
      "/legacy": "http://localhost:8080",
      "/static": "http://localhost:8080",
    },
  },
});
