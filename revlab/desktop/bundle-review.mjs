// Share the exact same Tailwind source set as the desktop review window.
import "./sync-ui.mjs";
import { build } from "esbuild";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";
const root = fileURLToPath(new URL(".", import.meta.url));
const web = path.resolve(root, "../../web");
const out = path.resolve(root, "../../dist/review-v3");
const js = await build({
	absWorkingDir: root,
	entryPoints: ["review-browser.tsx"],
	bundle: true,
	write: false,
	minify: true,
	alias: { "@": path.join(web, "src") },
	nodePaths: [path.join(web, "node_modules")],
	jsx: "automatic",
	platform: "browser",
	target: ["safari16", "chrome110"],
	define: {
		"process.env.NODE_ENV": '"production"',
		"process.env.NEXT_PUBLIC_MOCK": '"0"',
	},
});
const css = await readFile(path.join(root, "dist/review.css"), "utf8");
const script = js.outputFiles[0].text.replaceAll(/<\/script/gi, "<\\/script");
await mkdir(out, { recursive: true });
await writeFile(
	path.join(out, "Review-3.0.html"),
	`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'none';"><title>ARTEX · 3.0</title><style>${css}</style></head><body><div id="root"></div><script>try{if(!localStorage.getItem('artex.locale'))localStorage.setItem('artex.locale','zh-CN')}catch{}document.documentElement.classList.toggle('dark',matchMedia('(prefers-color-scheme: dark)').matches)</script><script>${script}</script></body></html>`,
);
