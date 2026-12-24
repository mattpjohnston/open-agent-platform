import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import solidPlugin from "@solidjs/vite-plugin";
import { defineConfig, type Plugin } from "vite";

const STATIC_ASSETS: ReadonlyArray<{ readonly from: string; readonly to: string }> = [
  { from: "public/fonts/paper.woff2", to: "assets/paper.woff2" },
  { from: "public/fonts/OFL.txt", to: "assets/OFL.txt" },
  { from: "public/fonts/sans.woff2", to: "assets/sans.woff2" },
  { from: "public/fonts/sans-license.txt", to: "assets/sans-license.txt" },
  { from: "public/icon.svg", to: "assets/icon.svg" },
  { from: "public/manifest.webmanifest", to: "manifest.webmanifest" },
  { from: "public/sw.js", to: "sw.js" },
];

function deterministicStaticAssetsPlugin(): Plugin {
  return {
    name: "oap-deterministic-static-assets",
    generateBundle() {
      for (const item of STATIC_ASSETS) {
        const source = readFileSync(resolve(import.meta.dirname, item.from));
        this.emitFile({
          type: "asset",
          fileName: item.to,
          source,
        });
      }
    },
  };
}

export default defineConfig({
  plugins: [solidPlugin(), deterministicStaticAssetsPlugin()],
  publicDir: false,
  base: "/",
  clearScreen: false,
  build: {
    target: "es2022",
    outDir: process.env.OAP_WEB_DIST_DIR || "../internal/ui/dist",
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
