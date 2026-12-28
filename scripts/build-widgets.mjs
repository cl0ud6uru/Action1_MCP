import { build } from "vite";
import { viteSingleFile } from "vite-plugin-singlefile";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const widgets = ["endpoint-inventory", "missing-updates", "automation-history", "group-report"];

for (const name of widgets) {
  await build({
    root: `${root}widgets/${name}`,
    plugins: [viteSingleFile()],
    build: {
      outDir: `${root}dist/widgets/${name}`,
      emptyOutDir: true,
      target: "es2022",
    },
    logLevel: "warn",
  });
  console.log(`built dist/widgets/${name}/index.html`);
}
