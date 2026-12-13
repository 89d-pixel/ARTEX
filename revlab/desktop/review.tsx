import * as React from "react";
import { createRoot } from "react-dom/client";
import { Toaster, toast } from "sonner";
import { ReviewWorkbench } from "@/components/text-review/review-workbench";

const native = (
	window as Window & {
		__TAURI__?: {
			core: {
				invoke: (cmd: string, args: Record<string, string>) => Promise<boolean>;
			};
		};
	}
).__TAURI__;

function close() {
	if (native && navigator.platform.startsWith("Mac")) {
		void native.core
			.invoke("dismiss_review_window", {})
			.catch(() => toast.error("关闭文稿审阅失败"));
	} else {
		location.replace(new URL("index.html", location.href).href);
	}
}

async function download(name: string, text: string) {
	const safeName = name
		.replace(/[\\/:*?"<>|\x00-\x1f]/g, "_")
		.replace(/^\.+/, "")
		.trim();
	const extension = safeName.endsWith(".json") ? ".json" : ".txt";
	const filename =
		Array.from(
			(extension === ".json" ? safeName.slice(0, -5) : safeName) || "review",
		)
			.slice(0, 60)
			.join("") + extension;
	try {
		if (native && navigator.platform.startsWith("Mac")) {
			const saved = await native.core.invoke("save_review_text", {
				filename,
				text,
			});
			if (saved) toast.success("文本已导出");
			return;
		}
		const link = document.createElement("a");
		const url = URL.createObjectURL(
			new Blob([text], { type: "text/plain;charset=utf-8" }),
		);
		link.download = filename;
		link.href = url;
		link.click();
		setTimeout(() => URL.revokeObjectURL(url), 5000);
	} catch {
		toast.error("导出失败，请检查保存位置和可用空间");
	}
}

createRoot(document.getElementById("review-root")!).render(
	<React.StrictMode>
		<ReviewWorkbench
			scope="local-documents"
			startCatalog={Boolean(
				(window as Window & { __REVIEW_STANDALONE__?: boolean })
					.__REVIEW_STANDALONE__,
			)}
			desktop={{ close, download }}
		/>
		<Toaster
			position="bottom-right"
			theme={
				document.documentElement.classList.contains("dark") ? "dark" : "light"
			}
		/>
	</React.StrictMode>,
);
