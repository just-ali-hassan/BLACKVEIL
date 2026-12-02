import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const daemonTarget = `http://127.0.0.1:${process.env.BLACKVEIL_PORT ?? "4243"}`;

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: "react-vendor",
              test: /[\\/]node_modules[\\/](react|react-dom|scheduler)[\\/]/,
              priority: 20,
            },
            {
              name: "motion-vendor",
              test: /[\\/]node_modules[\\/](motion|framer-motion)[\\/]/,
              priority: 15,
            },
            {
              name: "ui-vendor",
              test: /[\\/]node_modules[\\/](@base-ui|lucide-react|zod)[\\/]/,
              priority: 10,
            },
          ],
        },
      },
    },
  },
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy: {
      "/api/v1": {
        target: daemonTarget,
        changeOrigin: true,
      },
      "/auth": {
        target: daemonTarget,
        changeOrigin: true,
      },
      "/healthz": {
        target: daemonTarget,
        changeOrigin: true,
      },
      "/ws": {
        target: daemonTarget,
        ws: true,
        changeOrigin: true,
      },
    },
  },
});
