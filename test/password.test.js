import { test } from "node:test";
import assert from "node:assert/strict";
import { generatePassword, CHARSETS, MIN_LENGTH, MAX_LENGTH } from "../src/security/password.js";

test("gera o tamanho pedido com todas as classes de caractere", () => {
  for (let i = 0; i < 200; i++) {
    const pw = generatePassword({ length: 20 });
    assert.equal(pw.length, 20);
    for (const set of Object.values(CHARSETS)) {
      assert.ok([...pw].some((c) => set.includes(c)), `faltou classe ${set} em ${pw}`);
    }
  }
});

test("usa apenas o alfabeto permitido (sem aspas, $, crase, barra, ':' ou espaço)", () => {
  const allowed = new Set(Object.values(CHARSETS).join(""));
  const sample = Array.from({ length: 300 }, () => generatePassword()).join("");
  for (const c of sample) assert.ok(allowed.has(c), `caractere inesperado: ${c}`);
  assert.doesNotMatch(sample, /['"`$\\: \n]/);
});

test("sem símbolos quando symbols=false", () => {
  assert.match(generatePassword({ length: 64, symbols: false }), /^[A-Za-z0-9]+$/);
});

test("não repete senhas (sanidade de aleatoriedade)", () => {
  const set = new Set(Array.from({ length: 1000 }, () => generatePassword({ length: 16 })));
  assert.equal(set.size, 1000);
});

test("distribuição aproximadamente uniforme (sem viés grosseiro de módulo)", () => {
  const total = 62000;
  const s = Array.from({ length: total / 62 }, () => generatePassword({ length: 62, symbols: false })).join("");
  const counts = new Map();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  assert.equal(counts.size, 62);
  for (const [, n] of counts) assert.ok(Math.abs(n - 1000) / 1000 < 0.25);
});

test("rejeita tamanhos fora da faixa", () => {
  assert.throws(() => generatePassword({ length: MIN_LENGTH - 1 }), RangeError);
  assert.throws(() => generatePassword({ length: MAX_LENGTH + 1 }), RangeError);
  assert.throws(() => generatePassword({ length: 20.5 }), RangeError);
});
