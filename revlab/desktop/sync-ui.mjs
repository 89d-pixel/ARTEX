import { build } from "esbuild";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { mkdir, readFile, writeFile, copyFile } from "node:fs/promises";
import path from "node:path";

const root = fileURLToPath(new URL(".", import.meta.url));
const web = path.resolve(root, "../../web");
const requireWeb = createRequire(path.join(web, "package.json"));
const postcss = requireWeb("postcss");
const tailwind = requireWeb("@tailwindcss/postcss");
const output = path.join(root, "dist");
const src = path.join(web, "src");
const read = (name) => readFile(path.join(root, name), "utf8");
const { version } = JSON.parse(await read("package.json"));
if (
	version !== JSON.parse(await read("src-tauri/tauri.conf.json")).version ||
	version !==
		(await read("src-tauri/Cargo.toml")).match(/^version = "([^"]+)"/m)?.[1]
)
	throw new Error("Desktop versions disagree");
await mkdir(output, { recursive: true });
await build({
	absWorkingDir: root,
	entryPoints: ["review.tsx"],
	outdir: output,
	bundle: true,
	minify: true,
	alias: { "@": src },
	nodePaths: [path.join(web, "node_modules")],
	jsx: "automatic",
	platform: "browser",
	target: ["safari16", "chrome110"],
	define: {
		"process.env.NODE_ENV": '"production"',
		"process.env.NEXT_PUBLIC_MOCK": '"0"',
	},
});
const cssPath = path.join(src, "app/globals.css");
const css = (await readFile(cssPath, "utf8")).replace(
	'@import "tailwindcss";',
	'@import "tailwindcss" source(none);\n@source "../components/text-review";\n@source "../components/ui";',
);
const compiled = await postcss([
	tailwind({ base: web, optimize: true }),
]).process(css, { from: cssPath });
await writeFile(
	path.join(output, "review.css"),
	compiled.css +
		"\n:root{--font-geist:system-ui;--font-geist-mono:ui-monospace} body{margin:0}\n",
);
await copyFile(
	path.join(root, "review.html"),
	path.join(output, "review.html"),
);
await writeFile(
	path.join(output, "index.html"),
	(await read("index.html")).replace("__REVIEW_VERSION__", version),
);
