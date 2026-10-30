#!/usr/bin/env node
import { parseArgs } from "node:util";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import path from "node:path";
import { loadConfig, DEMO } from "../src/config.js";
import { MemoryVault } from "../src/vault/memory-vault.js";
import { BitwardenCliVault } from "../src/vault/bitwarden-cli-vault.js";
import { buildComplianceReport } from "../src/compliance/age.js";
import { renderComplianceHtml } from "../src/report/html.js";
import { selectForRotation, planHash } from "../src/rotation/selection.js";
import { runRotation } from "../src/rotation/engine.js";
import { RotationHistory } from "../src/rotation/history.js";
import { defaultConnectors, simulatedConnectors } from "../src/connectors/index.js";
import { SshPool } from "../src/connectors/ssh-session.js";

const USAGE = `credential-rotation-engine

Uso:
  cre audit  [--demo | --export <arquivo.json>] [--html <saida.html>] [--json]
  cre rotate [--demo | --export <arquivo.json>] --inventory <inventario.json>
             [--only <id,id>] [--force] [--concurrency <n>]
             [--execute --confirm <hash-do-plano>]
  cre history [--demo]

Sem --export/--demo, lê o cofre pelo Bitwarden CLI (exige BW_SESSION).
rotate é SEMPRE dry-run, a menos que --execute e --confirm sejam passados.`;

const { values: opt, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    demo: { type: "boolean", default: false },
    export: { type: "string" },
    inventory: { type: "string" },
    html: { type: "string" },
    json: { type: "boolean", default: false },
    only: { type: "string" },
    force: { type: "boolean", default: false },
    concurrency: { type: "string" },
    execute: { type: "boolean", default: false },
    confirm: { type: "string" },
    help: { type: "boolean", short: "h", default: false },
  },
});

const cmd = positionals[0];
const cfg = loadConfig();
const now = opt.demo ? DEMO.now : new Date();

async function openVault() {
  if (opt.demo) return MemoryVault.fromExport(DEMO.exportFile);
  if (opt.export) return MemoryVault.fromExport(path.resolve(opt.export));
  return new BitwardenCliVault();
}

async function loadInventory() {
  const file = opt.demo ? DEMO.inventoryFile : opt.inventory;
  if (!file) throw new Error("--inventory é obrigatório (ou use --demo)");
  const inv = JSON.parse(await readFile(path.resolve(file), "utf8"));
  if (!Array.isArray(inv.targets)) throw new Error("inventário deve ter um array 'targets'");
  return inv.targets;
}

async function audit() {
  const vault = await openVault();
  const inventory = opt.demo || opt.inventory ? await loadInventory().catch(() => []) : [];
  const overrides = new Map(inventory.filter((t) => t.policy).map((t) => [t.vaultItemId, t.policy]));
  const report = buildComplianceReport(await vault.listItems(), cfg.policy, { now, overrides });

  if (opt.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    const t = report.totals;
    console.log(`Itens: ${t.total} | vencidas: ${t.expired} | vencem em breve: ${t.expiring} | em dia: ${t.ok} | sem data: ${t.unknown}`);
    for (const r of report.rows) {
      console.log(`  ${r.status.padEnd(9)} ${String(r.ageDays ?? "-").padStart(4)}d / ${r.maxAgeDays}d  ${r.name}`);
    }
  }
  if (opt.html) {
    const out = path.resolve(opt.html);
    await mkdir(path.dirname(out), { recursive: true });
    await writeFile(out, renderComplianceHtml(report), "utf8");
    console.log(`\nRelatório HTML: ${out}`);
  }
}

async function rotate() {
  const vault = await openVault();
  const inventory = await loadInventory();
  const connectors = opt.demo ? simulatedConnectors() : defaultConnectors();
  const { selected, skipped } = selectForRotation({
    items: await vault.listItems(),
    inventory,
    policy: cfg.policy,
    connectors,
    now,
    onlyIds: opt.only ? opt.only.split(",").map((s) => s.trim()) : null,
    force: opt.force,
  });

  const hash = planHash(selected);
  const dryRun = !opt.execute;
  console.log(`${dryRun ? "DRY-RUN" : "EXECUÇÃO REAL"}${opt.demo ? " (demonstração, conectores simulados)" : ""}`);
  console.log(`Plano: ${selected.length} item(ns) para rotacionar, ${skipped.length} ignorado(s). Hash do plano: ${hash}\n`);
  for (const s of skipped) console.log(`  ignorado  ${s.name ?? s.vaultItemId}: ${s.reason}`);
  if (selected.length === 0) return;

  const history = new RotationHistory(opt.demo ? DEMO.historyFile : cfg.historyFile);
  const concurrency = opt.concurrency ? Number(opt.concurrency) : cfg.concurrency;
  const { results } = await runRotation({
    vault,
    connectors,
    selected,
    ctx: { ssh: new SshPool({ vault }) },
    history,
    dryRun,
    confirm: opt.confirm ?? null,
    operator: cfg.operator,
    concurrency,
    now: () => now,
    onResult: (r) => console.log(`  ${r.outcome.padEnd(28)} ${r.name} -> ${r.detail}`),
  });

  const pending = results.filter((r) => r.needsReconciliation);
  if (dryRun) {
    console.log(`\nNada foi alterado. Para executar exatamente este plano:\n  cre rotate ${opt.demo ? "--demo" : "--inventory <arquivo>"} --execute --confirm ${hash}`);
  } else if (pending.length) {
    console.log(`\nATENÇÃO: ${pending.length} item(ns) exigem reconciliação manual (campo "rotation:pending-password" no cofre).`);
    process.exitCode = 2;
  }
  if (results.some((r) => /failed|unknown/.test(r.outcome))) process.exitCode ||= 1;
}

async function showHistory() {
  const history = new RotationHistory(opt.demo ? DEMO.historyFile : cfg.historyFile);
  for (const h of await history.readAll()) console.log(`${h.ts}  ${h.outcome.padEnd(28)} ${h.name}  (${h.connector}, run ${h.runId.slice(0, 8)})`);
}

const commands = { audit, rotate, history: showHistory };

if (opt.help || !commands[cmd]) {
  console.log(USAGE);
  process.exitCode = opt.help ? 0 : 1;
} else {
  commands[cmd]().catch((err) => {
    console.error(`erro: ${err.message}`);
    process.exitCode = 1;
  });
}
