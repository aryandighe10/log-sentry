import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  return {
    plugins: [react()],
    server: {
      port: 5173,
      // Dev proxy so the browser talks to one origin; no CORS setup needed locally.
      proxy: { "/api": env.VITE_API_PROXY_TARGET || "http://127.0.0.1:8000" },
    },
  };
});
