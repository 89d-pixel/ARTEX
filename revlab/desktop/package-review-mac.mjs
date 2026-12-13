import { execFileSync } from "node:child_process";
import {
	chmodSync,
	copyFileSync,
	mkdirSync,
	mkdtempSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import os from "node:os";
const root = fileURLToPath(new URL(".", import.meta.url));
const out = path.resolve(root, "../../dist/review-v3");
const target = "aarch64-apple-darwin";
const rust = path.join(root, "src-tauri");
const call = (cmd, args, cwd = root) =>
	execFileSync(cmd, args, { cwd, stdio: "inherit" });
if (process.platform !== "darwin") throw new Error("Requires macOS");
call("npm", ["run", "build:review"]);
call(
	"cargo",
	[
		"build",
		"--locked",
		"--release",
		"--target",
		target,
		"--example",
		"review_desktop",
	],
	rust,
);
const stage = mkdtempSync(path.join(os.tmpdir(), "artex-review-"));
try {
	const app = path.join(stage, "ARTEX Review.app");
	const contents = path.join(app, "Contents");
	mkdirSync(path.join(contents, "MacOS"), { recursive: true });
	mkdirSync(path.join(contents, "Resources"));
	const binary = path.join(contents, "MacOS", "review_desktop");
	copyFileSync(
		path.join(rust, "target", target, "release/examples/review_desktop"),
		binary,
	);
	chmodSync(binary, 0o755);
	copyFileSync(
		path.join(rust, "icons/icon.icns"),
		path.join(contents, "Resources/icon.icns"),
	);
	const info = {
		CFBundleName: "ARTEX Review",
		CFBundleDisplayName: "ARTEX Review",
		CFBundleIdentifier: "io.artex.review.standalone",
		CFBundlePackageType: "APPL",
		CFBundleExecutable: "review_desktop",
		CFBundleIconFile: "icon.icns",
		CFBundleShortVersionString: "3.0.0",
		CFBundleVersion: "30001",
		LSMinimumSystemVersion: "12.0",
		NSHighResolutionCapable: true,
	};
	const plist = path.join(contents, "Info.plist");
	writeFileSync(plist, JSON.stringify(info));
	call("plutil", ["-convert", "xml1", plist]);
	call("codesign", ["--force", "--timestamp=none", "--sign", "-", app]);
	call("codesign", ["--verify", "--deep", "--strict", app]);
	const name = "ARTEX-Review-3.0.0-rc1-arm64.zip";
	const zip = path.join(stage, name);
	call("ditto", ["-c", "-k", "--keepParent", app, zip]);
	call("ditto", ["-x", "-k", zip, path.join(stage, "verify")]);
	call("codesign", [
		"--verify",
		"--deep",
		"--strict",
		path.join(stage, "verify", "ARTEX Review.app"),
	]);
	const dest = path.join(out, name);
	copyFileSync(zip, dest);
	call("shasum", ["-a", "256", dest]);
} finally {
	rmSync(stage, { recursive: true, force: true });
}
