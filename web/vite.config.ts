import solidPlugin from "@solidjs/vite-plugin";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [solidPlugin()],
  publicDir: "public",
  base: "/",
  clearScreen: false,
  build: {
    target: "es2022",
    outDir: process.env.OAP_WEB_DIST_DIR || "dist",
    emptyOutDir: true,
    cssCodeSplit: false,
    assetsInlineLimit: 0,
    sourcemap: false,
    rollupOptions: {
      output: {
        entryFileNames: "assets/cockpit.js",
        chunkFileNames: "assets/[name].js",
        assetFileNames: (info) =>
          info.names?.some((n) => n.endsWith(".css"))
            ? "assets/cockpit.css"
            : "assets/[name][extname]",
      },
    },
  },
});
