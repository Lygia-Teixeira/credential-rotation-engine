import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { shellQuote, assertUnixUsername, assertMysqlAccount, sqlStringLiteral } from "../src/security/shell.js";
import { escapeHtml } from "../src/security/html.js";

test("shellQuote envolve em aspas simples e escapa aspas internas", () => {
  assert.equal(shellQuote("abc"), "'abc'");
  assert.equal(shellQuote("it's"), "'it'\\''s'");
  assert.equal(shellQuote(""), "''");
  assert.equal(shellQuote("$(id); `x` | y"), "'$(id); `x` | y'");
});

test("shellQuote rejeita byte nulo", () => {
  assert.throws(() => shellQuote("a\0b"), TypeError);
});

// Prova de ida e volta num shell POSIX real, quando houver um disponível.
test("shellQuote: o shell devolve exatamente o valor original", (t) => {
  try {
    execFileSync("sh", ["-c", "true"]);
  } catch {
    t.skip("sh não disponível nesta máquina");
    return;
  }
  const payloads = ["it's", "a'b'c", "$(echo injetado)", "`echo injetado`", "x; echo injetado", "\\n\\t", `'"'"'`, "espaço e  tab\t"];
  for (const p of payloads) {
    const out = execFileSync("sh", ["-c", `printf %s ${shellQuote(p)}`]).toString();
    assert.equal(out, p);
  }
});

test("assertUnixUsername aceita nomes válidos e recusa injeção", () => {
  for (const ok of ["deploy", "_svc", "app-01", "a_b"]) assert.equal(assertUnixUsername(ok), ok);
  for (const bad of ["root;id", "Deploy", "-rf", "a b", "", "x".repeat(40), "$(id)", null]) {
    assert.throws(() => assertUnixUsername(bad));
  }
});

test("assertMysqlAccount valida usuário e host", () => {
  assert.doesNotThrow(() => assertMysqlAccount("app_orders", "localhost"));
  assert.doesNotThrow(() => assertMysqlAccount("app", "10.0.0.%"));
  assert.throws(() => assertMysqlAccount("app' OR 1=1 --", "localhost"));
  assert.throws(() => assertMysqlAccount("app", "local'host"));
});

test("sqlStringLiteral escapa barra invertida e aspas", () => {
  assert.equal(sqlStringLiteral("abc"), "'abc'");
  assert.equal(sqlStringLiteral("a'b"), "'a''b'");
  assert.equal(sqlStringLiteral("a\\'b"), "'a\\\\''b'");
});

test("escapeHtml neutraliza marcação", () => {
  assert.equal(escapeHtml(`<img src=x onerror="alert('1')">&`), "&lt;img src=x onerror=&quot;alert(&#39;1&#39;)&quot;&gt;&amp;");
  assert.equal(escapeHtml(null), "");
});
