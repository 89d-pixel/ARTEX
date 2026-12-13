import { createRoot } from "react-dom/client";
import { Toaster } from "sonner";
import { ReviewWorkbench } from "@/components/text-review/review-workbench";
import { Layers } from "lucide-react";
createRoot(document.getElementById("root")!).render(
	<main className="min-h-dvh bg-background text-foreground">
		<header className="flex flex-wrap items-center gap-2 border-b px-4 py-3">
			<strong className="mr-auto flex items-center gap-2 text-sm">
				<Layers className="size-4 text-teal-600" />
				ARTEX · 3.0
			</strong>
			<ReviewWorkbench
				scope="workspace"
				initiallyOpen={location.protocol === "file:"}
				startCatalog
			/>
			<ReviewWorkbench scope="workspace" />
		</header>
		<Toaster position="bottom-right" />
	</main>,
);
