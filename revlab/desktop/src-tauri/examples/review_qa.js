(async () => {
	const invoke = window.__TAURI__.core.invoke;
	const report = (stage) => invoke("report", { stage });
	const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
	const assert = (condition, label) => {
		if (!condition) throw Error(label);
	};
	const get = (name, i = 0) =>
		document.querySelectorAll(
			'[data-testid="' +
				(name.startsWith("catalog-") ? name : "review-" + name) +
				'"]',
		)[i];
	async function until(fn, label) {
		for (let i = 0; i < 100; i++) {
			const value = fn();
			if (value) return value;
			await sleep(50);
		}
		throw Error(label + " " + document.body.innerText.slice(0, 380));
	}
	async function click(name, i = 0) {
		const el = await until(() => {
			const e = get(name, i);
			return e && !e.disabled && e.offsetWidth && e;
		}, name);
		el.scrollIntoView({ block: "nearest" });
		await sleep(60);
		const box = el.getBoundingClientRect();
		const target = document.elementFromPoint(
			box.x + box.width / 2,
			box.y + box.height / 2,
		);
		assert(
			target && el.contains(target),
			"obstructed: " + name + " by " + target?.outerHTML.slice(0, 120),
		);
		el.click();
		await sleep(100);
	}
	const version = (n) =>
		until(() => get("version")?.textContent.trim() === "v" + n, "version " + n);
	async function fill(name, text) {
		const e = await until(() => get(name), name);
		e.focus();
		Object.getOwnPropertyDescriptor(Object.getPrototypeOf(e), "value").set.call(
			e,
			text,
		);
		e.dispatchEvent(new Event("input", { bubbles: true }));
		await sleep(90);
	}
	async function load(side, text) {
		const transfer = new DataTransfer();
		transfer.items.add(new File([text], side + ".txt", { type: "text/plain" }));
		const input =
			document.querySelectorAll("input[type=file]")[side === "before" ? 0 : 1];
		input.files = transfer.files;
		input.dispatchEvent(new Event("change", { bubbles: true }));
		await until(
			() => get(side).value === text.replaceAll("\r\n", "\n"),
			side + " import",
		);
	}
	async function layout(stage) {
		const root = get("dialog");
		const b = root.getBoundingClientRect();
		assert(
			b.width >= innerWidth - 2 && b.height >= innerHeight - 2,
			"panel size " + b.width + "x" + b.height,
		);
		assert(
			root.scrollWidth <= root.clientWidth + 1 &&
				document.documentElement.scrollWidth <= innerWidth + 1,
			"overflow " + stage,
		);
		await report("PASS " + stage + " " + innerWidth + "x" + innerHeight);
	}
	const phase = localStorage.getItem("qa-phase");
	const status = async (expected, attempts = 70) => {
		for (let i = 0; i < attempts; i++) {
			if ((await invoke("qa_status")) === expected) return;
			await sleep(80);
		}
		throw Error(
			"review window expected " +
				expected +
				" " +
				document.body.innerText.slice(-160),
		);
	};
	const first = "01 · 日程",
		second = "02 · 议题";
	try {
		if (location.pathname != "/review.html") {
			const open = await until(
				() => document.getElementById("review-button"),
				"launcher",
			);
			assert(
				open.offsetWidth > 0 &&
					document.body.innerText.includes(window.qaVersion),
				"launcher version",
			);
			if (
				document.documentElement.dataset.theme !==
				(window.qaNarrow ? "light" : "dark")
			)
				document.getElementById("theme-toggle-button").click();
			localStorage.setItem("qa-phase", "start");
			const page = document.URL;
			open.click();
			await status("visible");
			await status("absent", 425);
			assert(document.URL === page && open.isConnected, "main page replaced");
			assert(localStorage.getItem("qa-phase") === "reopen", "premature close");
			open.click();
			await status("visible");
			await status("absent");
			assert(
				localStorage.getItem("qa-phase") === "closed" && document.URL === page,
				"second close",
			);
			await report("PASS original window intact; persisted documents reopened");
			await report("DONE");
			return;
		}
		await until(() => get("title"), "review mount");
		await sleep(450);
		assert(
			document.documentElement.classList.contains("dark") === !window.qaNarrow,
			"theme",
		);
		if (phase === "start") {
			assert(!get("doc"), "non-empty storage");
			await layout("review");
			await fill("title", first);
			await invoke("qa_action", { action: "show" });
			await invoke("qa_action", { action: "close" });
			await status("hidden");
			await invoke("qa_action", { action: "show" });
			await status("visible");
			assert(get("title").value === first, "lost draft on hide/show");
			await report("PASS singleton and hidden draft restored");
			await load("before", "周六 🎨\r\n请带书\r\n书店");
			await load("after", "周日 🎨\r\n请带书\r\n公园");
			await click("compare");
			await layout("compare");
			assert(get("change", 1) && !get("change", 2), "hunks");
			await click("annotate");
			await fill("section", "时间变更");
			await click("accept");
			await click("reject", 1);
			await click("result");
			const result = get("text").textContent.replace(/[\d\s]/g, "");
			assert(result === "周日🎨请带书书店", "decisions: " + result);
			await click("save");
			await version(1);
			await click("lock");
			await version(2);
			await report("PASS import, decisions, note, lock");
			localStorage.setItem("qa-phase", "reload");
			location.reload();
			return;
		}
		if (phase === "reopen") {
			await until(() => get("doc", 1), "saved documents");
			await click("doc");
			await version(8);
			await click("outcome");
			assert(
				get("outcome-state").dataset.state === "reviewed" &&
					get("answer").value === "书店",
				"persisted answer lost",
			);
			await click("collection");
			await click("book-result");
			await until(() => get("book-text").innerText.includes("书店"), "reopen");
			localStorage.setItem("qa-phase", "closed");
			document.querySelector("[data-slot=dialog-close]").click();
			return;
		}
		assert(phase === "reload", "missing session state " + phase);
		await click("doc");
		await version(2);
		assert(get("accept").disabled && get("title").readOnly, "lock");
		await click("note");
		assert(get("section-note").textContent === "时间变更", "annotation");
		await click("note-source");
		assert(get("text").textContent.includes("周六"), "source");
		await click("unlock");
		await version(3);
		await click("edit");
		await fill("title", "暂时重命名");
		await click("save");
		await version(4);
		await click("history");
		await click("history-1");
		await click("restore-1");
		await version(5);
		assert(get("title").value === first && get("history-4"), "restore");
		await fill("search", "公园");
		await click("hit");
		assert(get("text").textContent.includes("公园"), "search");
		await layout("history and search");
		await click("result");
		await click("export");
		await sleep(1500);
		assert(
			!document.querySelector("[data-sonner-toast]"),
			"cancel reported success or error",
		);
		await click("export");
		await until(
			() => document.querySelector("[data-sonner-toast][data-type=success]"),
			"export",
		);
		await report("PASS cancel + single export");
		await click("new");
		await fill("title", second);
		await load("before", "原议题");
		await load("after", "新议题");
		await click("save");
		await version(1);
		await click("collection");
		const texts = () =>
			[...get("book-text").querySelectorAll("pre")].map((e) => e.textContent);
		await until(
			() => texts()[1] === "新议题" && texts()[0].includes("公园"),
			"revised",
		);
		await click("book-result");
		await until(
			() =>
				texts()[1] === "原议题" &&
				texts()[0].includes("书店") &&
				!texts()[0].includes("公园"),
			"accepted",
		);
		await layout("collection");
		await until(
			() => !document.querySelector("[data-sonner-toast]"),
			"toast clear",
		);
		await click("book-export");
		await until(
			() => document.querySelector("[data-sonner-toast][data-type=success]"),
			"book export",
		);
		await click("book-notes");
		await until(() => texts()[0]?.includes("时间变更"), "book notes");
		await click("book-open");
		assert(get("title").value === first, "reopen compare");
		await report("PASS collection export + notes");
		await click("outcome");
		await fill("question", "在何处见面？");
		await fill("answer", "书店");
		await click("save");
		await version(6);
		assert(get("confirm-answer").disabled, "missing citation approved");
		await fill("source-line", "3");
		await click("save");
		await version(7);
		await click("confirm-answer");
		await version(8);
		assert(get("outcome-state").dataset.state === "reviewed", "review state");
		await layout("outcome");
		await until(
			() => !document.querySelector("[data-sonner-toast]"),
			"clear earlier export",
		);
		await click("export-answer");
		await until(
			() => document.querySelector("[data-sonner-toast][data-type=success]"),
			"review snapshot export",
		);
		await report("PASS versioned answer export");
		await click("open-source");
		assert(get("text").textContent.includes("书店"), "citation jump");
		await report("PASS question, citation, review and source jump");
		await click("catalog");
		await click("catalog-example");
		await click("catalog-focus");
		await click("catalog-source");
		await click("catalog-cite");
		await fill("answer", "Saturday at 10:00");
		await click("catalog-save");
		await click("confirm-answer");
		await until(
			() => get("outcome-state")?.dataset.state === "reviewed",
			"scoped answer",
		);
		await click("catalog-document");
		assert(
			get("before").readOnly && get("title").readOnly,
			"bound document source is editable",
		);
		await fill("after", "Saturday reading club at 10:00");
		await click("save");
		await version(3);
		await click("return-feature");
		await until(
			() => get("confirm-answer")?.disabled,
			"pending change must block review",
		);
		await click("catalog-document");
		await click("compare");
		await click("accept");
		await click("save");
		await version(4);
		await click("result");
		assert(
			get("text").textContent.includes("Saturday reading club"),
			"saved edits lost",
		);
		await click("return-feature");
		await click("confirm-answer");
		await until(
			() => get("outcome-state")?.dataset.state === "reviewed",
			"updated record not reviewed",
		);
		await report(
			"PASS feature document, pending gate, accepted version and re-review",
		);
		await click("catalog-all");
		await until(
			() => get("catalog-count")?.textContent.includes("1/2"),
			"scoped count",
		);
		await layout("catalog");
		await click("catalog-close");
		await click("catalog");
		await until(
			() => get("catalog-count")?.textContent.includes("1/2"),
			"catalog re-open",
		);
		await click("catalog-close");
		await report("PASS isolated build library, focus, review, reopen");
		localStorage.setItem("qa-phase", "reopen");
		document.querySelector("[data-slot=dialog-close]").click();
	} catch (error) {
		await report("FAIL " + error + " " + error.stack);
	}
})();
