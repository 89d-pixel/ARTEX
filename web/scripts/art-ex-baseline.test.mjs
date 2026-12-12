import ts from "typescript";

import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { test } from "node:test";

const matrix = readFileSync(new URL("../../revlab/docs/REQUIREMENTS.md", import.meta.url), "utf8");
const records = matrix
  .split("\n")
  .filter((line) => line.startsWith("|"))
  .map((line) =>
    line
      .split("|")
      .slice(1, -1)
      .map((item) => item.trim()),
  );
test("Cumulative ARTEX requirements keep their IDs, status and acceptance criteria", () => {
  const ids = records.filter(([id]) => /^R\d+$/.test(id));
  for (let i = 1; i <= 24; i++) {
    const key = `R${String(i).padStart(2, "0")}`;
    const rows = ids.filter(([id]) => id === key);
    assert.equal(rows.length, 1, key);
    assert.equal(rows[0].length, 4);
    assert.ok(rows[0].every(Boolean));
  }
});

test("24 original ARTEX routes stay enabled alongside Studio", () => {
  const sidebar = readFileSync(new URL("../src/navigation/sidebar/sidebar-items.ts", import.meta.url), "utf8");
  const tree = ts.createSourceFile("sidebar.ts", sidebar, ts.ScriptTarget.Latest);
  const links = new Map();
  function walk(node) {
    if (ts.isObjectLiteralExpression(node)) {
      const props = new Map(
        node.properties.filter(ts.isPropertyAssignment).map((prop) => [prop.name.getText(tree), prop.initializer]),
      );
      const id = props.get("id");
      const url = props.get("url");
      if (id && ts.isStringLiteral(id) && url && ts.isStringLiteral(url)) {
        assert.ok(!links.has(id.text), `duplicate navigation id ${id.text}`);
        if (props.get("disabled")?.kind !== ts.SyntaxKind.TrueKeyword) links.set(id.text, url.text);
      }
    }
    ts.forEachChild(node, walk);
  }
  walk(tree);
  const original = records.filter(([, url]) => url?.startsWith("/"));
  assert.equal(new Set(original.map(([id]) => id)).size, 24);
  for (const [id, url] of [...original, ["studio", "/function/studio"]]) {
    assert.equal(links.get(id), url, id);
    assert.ok(existsSync(new URL(`../src/app/(main)${url}/page.tsx`, import.meta.url)), url);
  }
});
