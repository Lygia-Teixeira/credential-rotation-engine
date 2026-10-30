import { randomUUID } from "node:crypto";
import { generatePassword } from "../security/password.js";
import { stagePending, clearPending, commitPassword, getPending } from "../vault/item-mutations.js";
import { groupBy, runWithConcurrency } from "./concurrency.js";
import { planHash } from "./selection.js";
import { redact } from "./history.js";

export const OUTCOME = Object.freeze({
  WOULD_ROTATE: "would-rotate",
  PRECHECK_FAILED: "precheck-failed",
  PENDING_EXISTS: "pending-from-previous-run",
  STAGE_FAILED: "vault-stage-failed",
  ROLLED_BACK: "apply-failed-rolled-back",
  ROLLBACK_FAILED: "apply-failed-rollback-failed",
  OUTCOME_UNKNOWN: "apply-outcome-unknown",
  COMMIT_FAILED: "vault-commit-failed",
  ROTATED: "rotated",
});

/**
 * Executa (ou simula) a rotação de um lote já selecionado.
 *
 * Ordem de uma rotação real (por item) — "cofre primeiro, em duas fases":
 *   1. precheck no alvo (somente leitura)
 *   2. gera senha nova (crypto.randomBytes)
 *   3. STAGE: grava a senha nova num campo oculto do item no cofre;
 *      login.password continua com a senha antiga (que ainda vale)
 *   4. APPLY: troca a senha no sistema de destino
 *        - falhou de forma conhecida -> ROLLBACK: remove o campo pendente
 *        - resultado desconhecido (timeout) -> mantém as duas senhas no
 *          item e marca para reconciliação manual
 *   5. COMMIT: login.password = nova; antiga vai para passwordHistory
 *
 * Invariante: em nenhum momento a única cópia da senha que funciona no
 * alvo existe só na memória deste processo. Se o processo morrer entre 3
 * e 5, o item no cofre tem a senha antiga E a nova.
 *
 * @param {object} p
 * @param {boolean} [p.dryRun=true]    padrão seguro: só precheck
 * @param {string}  [p.confirm]        obrigatório quando dryRun=false; deve
 *                                     ser igual a planHash(selected)
 */
export async function runRotation({
  vault,
  connectors,
  selected,
  ctx,
  history = null,
  dryRun = true,
  confirm = null,
  operator = null,
  concurrency = 3,
  generate = () => generatePassword(),
  now = () => new Date(),
  onResult = () => {},
}) {
  const expected = planHash(selected);
  if (!dryRun && confirm !== expected) {
    throw new Error(`execução real recusada: --confirm deve ser o hash do plano revisado no dry-run (${expected})`);
  }
  if (!dryRun && !history) throw new Error("execução real exige histórico configurado");

  const runId = randomUUID();

  async function record(sel, outcome, phase, detail, extra = {}) {
    const result = { runId, operator, vaultItemId: sel.vaultItemId, name: sel.name, connector: sel.connector, groupKey: sel.groupKey, outcome, phase, detail, ...extra };
    if (!dryRun) await history.append(result);
    onResult(result);
    return result;
  }

  async function processItem(sel) {
    const connector = connectors[sel.connector];

    try {
      const pre = await connector.precheck(sel.target, ctx);
      if (dryRun) return record(sel, OUTCOME.WOULD_ROTATE, "precheck", pre.detail);
    } catch (err) {
      return record(sel, OUTCOME.PRECHECK_FAILED, "precheck", redact(err.message));
    }

    let current;
    try {
      current = await vault.getItem(sel.vaultItemId);
    } catch (err) {
      return record(sel, OUTCOME.STAGE_FAILED, "stage", redact(err.message));
    }
    if (getPending(current)) {
      return record(sel, OUTCOME.PENDING_EXISTS, "stage", "item tem senha pendente de execução anterior; reconcilie antes", { needsReconciliation: true });
    }

    const newPassword = generate();
    const secrets = [newPassword];

    try {
      await vault.updateItem(sel.vaultItemId, (item) => stagePending(item, newPassword));
    } catch (err) {
      return record(sel, OUTCOME.STAGE_FAILED, "stage", redact(err.message, secrets));
    }

    let applied;
    try {
      applied = await connector.apply(sel.target, newPassword, ctx);
    } catch (err) {
      if (err.outcomeUnknown) {
        return record(sel, OUTCOME.OUTCOME_UNKNOWN, "apply", `${redact(err.message, secrets)}; senha antiga em login.password e nova no campo pendente`, { needsReconciliation: true });
      }
      try {
        await vault.updateItem(sel.vaultItemId, clearPending);
        return record(sel, OUTCOME.ROLLED_BACK, "rollback", redact(err.message, secrets));
      } catch (rbErr) {
        return record(sel, OUTCOME.ROLLBACK_FAILED, "rollback", `${redact(err.message, secrets)}; rollback: ${redact(rbErr.message, secrets)}`, { needsReconciliation: true });
      }
    }

    try {
      await vault.updateItem(sel.vaultItemId, (item) => commitPassword(item, newPassword, now()));
    } catch (err) {
      return record(sel, OUTCOME.COMMIT_FAILED, "commit", `alvo já usa a senha nova (está no campo pendente): ${redact(err.message, secrets)}`, { needsReconciliation: true });
    }

    return record(sel, OUTCOME.ROTATED, "commit", applied.detail);
  }

  const groups = groupBy(selected, (s) => s.groupKey);
  const tasks = groups.map((group) => async () => {
    const out = [];
    for (const sel of group) out.push(await processItem(sel));
    return out;
  });

  try {
    const results = (await runWithConcurrency(tasks, concurrency)).flat();
    return { runId, planHash: expected, dryRun, results };
  } finally {
    await ctx?.ssh?.closeAll?.();
  }
}
