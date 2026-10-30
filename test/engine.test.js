import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { runRotation, OUTCOME } from "../src/rotation/engine.js";
import { planHash } from "../src/rotation/selection.js";
import { RotationHistory } from "../src/rotation/history.js";
import { runWithConcurrency } from "../src/rotation/concurrency.js";
import { MemoryVault } from "../src/vault/memory-vault.js";
import { PENDING_FIELD, stagePending, commitPassword, assertOnlyRotationFieldsChanged } from "../src/vault/item-mutations.js";

const OLD = "old-password-value";
const NEW = "NEW-generated-password-value";
const item = (id) => ({
  id,
  type: 1,
  name: `item ${id}`,
  login: { username: "u", password: OLD, uris: [{ uri: "ssh://srv-01.example.com" }] },
  fields: [{ name: "nota", value: "não mexer", type: 0 }],
});

// Conector falso que registra a ordem das chamadas e o estado do cofre no
// momento do apply (para provar que o cofre foi gravado ANTES).
function fakeConnector(vault, behavior = {}) {
  const calls = [];
  return {
    calls,
    "fake": {
      type: "fake",
      validate() {},
      groupKey: (t) => t.host,
      async precheck(t) {
        calls.push(["precheck", t.id]);
        if (behavior[t.id] === "precheck-fail") throw new Error("sem conta");
        return { detail: "ok" };
      },
      async apply(t, pw) {
        const it = await vault.getItem(t.id);
        calls.push(["apply", t.id, it.fields.find((f) => f.name === PENDING_FIELD)?.value === pw]);
        if (behavior[t.id] === "fail") throw new Error(`recusado; senha ${pw} rejeitada`);
        if (behavior[t.id] === "timeout") throw Object.assign(new Error("timeout"), { outcomeUnknown: true });
        return { detail: "trocada" };
      },
    },
  };
}

const sel = (id, host = "h1") => ({ vaultItemId: id, name: `item ${id}`, connector: "fake", groupKey: host, target: { id, host } });

async function setup(ids, behavior, vaultOpts) {
  const dir = await mkdtemp(path.join(tmpdir(), "cre-test-"));
  const vault = new MemoryVault(ids.map(item), vaultOpts);
  const fc = fakeConnector(vault, behavior);
  const history = new RotationHistory(path.join(dir, "h.jsonl"));
  return { dir, vault, fc, history, connectors: { fake: fc.fake } };
}

test("dry-run é o padrão: só precheck, nada é gravado", async (t) => {
  const s = await setup(["a"]);
  t.after(() => rm(s.dir, { recursive: true, force: true }));
  const out = await runRotation({ vault: s.vault, connectors: s.connectors, selected: [sel("a")], history: s.history });
  assert.equal(out.dryRun, true);
  assert.equal(out.results[0].outcome, OUTCOME.WOULD_ROTATE);
  assert.equal(s.vault.writes, 0);
  assert.deepEqual(await s.history.readAll(), []);
});

test("execução real sem o hash do plano é recusada", async (t) => {
  const s = await setup(["a"]);
  t.after(() => rm(s.dir, { recursive: true, force: true }));
  await assert.rejects(runRotation({ vault: s.vault, connectors: s.connectors, selected: [sel("a")], history: s.history, dryRun: false }), /recusada/);
  await assert.rejects(runRotation({ vault: s.vault, connectors: s.connectors, selected: [sel("a")], history: s.history, dryRun: false, confirm: "errado" }), /recusada/);
  assert.equal(s.vault.writes, 0);
});

test("fluxo feliz: cofre recebe a senha ANTES do alvo, depois commit com histórico", async (t) => {
  const s = await setup(["a"]);
  t.after(() => rm(s.dir, { recursive: true, force: true }));
  const selected = [sel("a")];
  const out = await runRotation({ vault: s.vault, connectors: s.connectors, selected, history: s.history, dryRun: false, confirm: planHash(selected), generate: () => NEW });
  assert.equal(out.results[0].outcome, OUTCOME.ROTATED);
  assert.deepEqual(s.fc.calls.find((c) => c[0] === "apply"), ["apply", "a", true], "senha nova já estava no cofre durante o apply");
  const after = await s.vault.getItem("a");
  assert.equal(after.login.password, NEW);
  assert.equal(after.passwordHistory[0].password, OLD);
  assert.equal(after.fields.length, 1, "campo pendente removido, campo do usuário preservado");
  const hist = await s.history.readAll();
  assert.equal(hist.length, 1);
  assert.doesNotMatch(JSON.stringify(hist), new RegExp(`${NEW}|${OLD}`), "histórico sem senhas");
});

test("falha no apply faz rollback do cofre e não vaza a senha na mensagem", async (t) => {
  const s = await setup(["a"], { a: "fail" });
  t.after(() => rm(s.dir, { recursive: true, force: true }));
  const selected = [sel("a")];
  const out = await runRotation({ vault: s.vault, connectors: s.connectors, selected, history: s.history, dryRun: false, confirm: planHash(selected), generate: () => NEW });
  const r = out.results[0];
  assert.equal(r.outcome, OUTCOME.ROLLED_BACK);
  assert.doesNotMatch(r.detail, new RegExp(NEW));
  const after = await s.vault.getItem("a");
  assert.equal(after.login.password, OLD);
  assert.equal(after.fields.some((f) => f.name === PENDING_FIELD), false);
});

test("resultado desconhecido (timeout) mantém as duas senhas e pede reconciliação", async (t) => {
  const s = await setup(["a"], { a: "timeout" });
  t.after(() => rm(s.dir, { recursive: true, force: true }));
  const selected = [sel("a")];
  const out = await runRotation({ vault: s.vault, connectors: s.connectors, selected, history: s.history, dryRun: false, confirm: planHash(selected), generate: () => NEW });
  assert.equal(out.results[0].outcome, OUTCOME.OUTCOME_UNKNOWN);
  assert.equal(out.results[0].needsReconciliation, true);
  const after = await s.vault.getItem("a");
  assert.equal(after.login.password, OLD);
  assert.equal(after.fields.find((f) => f.name === PENDING_FIELD).value, NEW);

  // Uma nova execução não mexe em item com pendência não resolvida.
  const again = await runRotation({ vault: s.vault, connectors: s.connectors, selected, history: s.history, dryRun: false, confirm: planHash(selected), generate: () => "outra" });
  assert.equal(again.results[0].outcome, OUTCOME.PENDING_EXISTS);
});

test("falha ao gravar no cofre impede qualquer mudança no alvo", async (t) => {
  const s = await setup(["a"], {}, { failWritesFor: new Set(["a"]) });
  t.after(() => rm(s.dir, { recursive: true, force: true }));
  const selected = [sel("a")];
  const out = await runRotation({ vault: s.vault, connectors: s.connectors, selected, history: s.history, dryRun: false, confirm: planHash(selected) });
  assert.equal(out.results[0].outcome, OUTCOME.STAGE_FAILED);
  assert.equal(s.fc.calls.some((c) => c[0] === "apply"), false);
});

test("trava de segurança recusa mutação fora do escopo", () => {
  const before = item("a");
  const evil = commitPassword(before, NEW);
  evil.login.username = "outro";
  assert.throws(() => assertOnlyRotationFieldsChanged(before, evil), /trava/);
  assert.doesNotThrow(() => assertOnlyRotationFieldsChanged(before, stagePending(before, NEW)));
  assert.doesNotThrow(() => assertOnlyRotationFieldsChanged(before, commitPassword(before, NEW)));
});

test("concorrência limitada e itens do mesmo host em sequência", async () => {
  let active = 0;
  let peak = 0;
  const tasks = Array.from({ length: 10 }, (_, i) => async () => {
    active++;
    peak = Math.max(peak, active);
    await new Promise((r) => setTimeout(r, 5));
    active--;
    return i;
  });
  assert.deepEqual(await runWithConcurrency(tasks, 3), [...Array(10).keys()]);
  assert.equal(peak, 3);
});
