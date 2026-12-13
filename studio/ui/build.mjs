import { build } from "vite";
import { writeFileSync } from "node:fs";
import react from "@vitejs/plugin-react";
const [r] = await build({
  configFile: false,
  plugins: [react()],
  build: {
    write: false,
    lib: { entry: "src/App.jsx", name: "APISentry", formats: ["iife"] },
  },
  define: { "process.env.NODE_ENV": '"production"' },
});
const css = r.output.find((x) => x.fileName.endsWith(".css")).source;
const js = r.output.find((x) => x.type === "chunk").code;
writeFileSync(
  "../index.html",
  `<!doctype html><html lang="en" data-hosted="no"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>APISentry · Overview</title><style>${css}</style></head><body><div id="root"></div><script>/*FIXTURE*/
${js.replaceAll("</script", "<\\/script")}</script></body></html>`,
);
