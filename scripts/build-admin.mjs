import { build } from "vite";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));

await build({
  root: `${root}admin`,
  base: "/admin/",
  build: {
    outDir: `${root}dist/admin-ui`,
    emptyOutDir: true,
    target: "es2022",
  },
  logLevel: "warn",
});

console.log("built dist/admin-ui/index.html");
