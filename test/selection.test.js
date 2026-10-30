import { test } from "node:test";
import assert from "node:assert/strict";
import { selectForRotation, planHash, SKIP } from "../src/rotation/selection.js";
import { defaultConnectors } from "../src/connectors/index.js";
import { MemoryVault } from "../src/vault/memory-vault.js";
import { DEMO } from "../src/config.js";
import { readFile } from "node:fs/promises";

const NOW = new Date("2026-10-01T12:00:00Z");
const policy = { maxAgeDays: 90, warnDays: 14, minAgeDays: 1 };
const connectors = defaultConnectors();
const ssh = { host: "srv-01.example.com", username: "rotator", auth: "key", hostKeySha256: "SHA256:x" };

const login = (id, pwRev) => ({ id, type: 1, name: `item ${id}`, login: { password: "p", passwordRevisionDate: pwRev } });
const entry = (id, extra = {}) => ({ vaultItemId: id, connector: "ssh-linux-user", target: { ssh, user: "deploy" }, ...extra });

test("seleciona só o que venceu e explica o resto", () => {
  const items = [login("old", "2026-01-01T00:00:00Z"), login("new", "2026-09-01T00:00:00Z"), login("fresh", "2026-10-01T06:00:00Z")];
  const inventory = [entry("old"), entry("new"), entry("fresh"), entry("missing")];
  const { selected, skipped } = selectForRotation({ items, inventory, policy, connectors, now: NOW });
  assert.deepEqual(selected.map((s) => s.vaultItemId), ["old"]);
  const reasons = Object.fromEntries(skipped.map((s) => [s.vaultItemId, s.reason]));
  assert.equal(reasons.new, SKIP.NOT_DUE);
  assert.equal(reasons.fresh, SKIP.TOO_RECENT);
  assert.equal(reasons.missing, SKIP.NOT_IN_VAULT);
});

test("--force inclui itens em dia, mas respeita minAgeDays", () => {
  const items = [login("new", "2026-09-01T00:00:00Z"), login("fresh", "2026-10-01T06:00:00Z")];
  const { selected } = selectForRotation({ items, inventory: [entry("new"), entry("fresh")], policy, connectors, now: NOW, force: true });
  assert.deepEqual(selected.map((s) => s.vaultItemId), ["new"]);
});

test("conector desconhecido, alvo inválido e desabilitado são ignorados", () => {
  const items = [login("a", "2026-01-01T00:00:00Z"), login("b", "2026-01-01T00:00:00Z"), login("c", "2026-01-01T00:00:00Z"), login("d", "2026-01-01T00:00:00Z")];
  const inventory = [
    entry("a", { connector: "whm-account" }),
    entry("b", { target: { ssh, user: "root;id" } }),
    entry("c", { target: { ssh: { ...ssh, password: "inline" }, user: "deploy" } }),
    entry("d", { enabled: false }),
  ];
  const { selected, skipped } = selectForRotation({ items, inventory, policy, connectors, now: NOW });
  assert.equal(selected.length, 0);
  assert.equal(skipped[0].reason, SKIP.UNKNOWN_CONNECTOR);
  assert.match(skipped[1].reason, /inválid/);
  assert.match(skipped[2].reason, /segredo inline/);
  assert.equal(skipped[3].reason, SKIP.DISABLED);
});

test("override de política por item e filtro --only", () => {
  const items = [login("a", "2026-07-20T00:00:00Z"), login("b", "2026-01-01T00:00:00Z")];
  const inventory = [entry("a", { policy: { maxAgeDays: 60 } }), entry("b")];
  const all = selectForRotation({ items, inventory, policy, connectors, now: NOW });
  assert.deepEqual(all.selected.map((s) => s.vaultItemId), ["a", "b"]);
  const only = selectForRotation({ items, inventory, policy, connectors, now: NOW, onlyIds: ["b"] });
  assert.deepEqual(only.selected.map((s) => s.vaultItemId), ["b"]);
});

test("planHash é estável à ordem e muda quando o plano muda", () => {
  const a = { vaultItemId: "1", connector: "c", groupKey: "h1" };
  const b = { vaultItemId: "2", connector: "c", groupKey: "h2" };
  assert.equal(planHash([a, b]), planHash([b, a]));
  assert.notEqual(planHash([a, b]), planHash([a]));
  assert.match(planHash([a]), /^[0-9a-f]{12}$/);
});

test("dados de exemplo: seleção do modo demonstração", async () => {
  const vault = await MemoryVault.fromExport(DEMO.exportFile);
  const { targets } = JSON.parse(await readFile(DEMO.inventoryFile, "utf8"));
  const { selected, skipped } = selectForRotation({ items: await vault.listItems(), inventory: targets, policy, connectors, now: DEMO.now });
  assert.equal(selected.length, 5);
  assert.equal(skipped.length, 4);
});
