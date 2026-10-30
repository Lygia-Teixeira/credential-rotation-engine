import { createHash } from "node:crypto";
import { evaluateItem, STATUS } from "../compliance/age.js";

export const SKIP = Object.freeze({
  NOT_IN_VAULT: "item do inventário não existe no cofre",
  NOT_LOGIN: "item não é do tipo Login",
  UNKNOWN_CONNECTOR: "conector desconhecido",
  INVALID_TARGET: "configuração de alvo inválida",
  NOT_DUE: "ainda dentro da política",
  TOO_RECENT: "rotacionado há menos que minAgeDays",
  DISABLED: "desabilitado no inventário",
});

/**
 * Decide o que entra no lote de rotação. Função pura: não toca em rede,
 * cofre ou disco, o que a torna fácil de testar e de auditar.
 *
 * @param {object} p
 * @param {Array} p.items          itens do cofre (formato bw / export JSON)
 * @param {Array} p.inventory      mapeamento item do cofre -> conector + alvo
 * @param {object} p.policy        { maxAgeDays, warnDays, minAgeDays }
 * @param {object} p.connectors    registro { [tipo]: conector }
 * @param {Date}   [p.now]
 * @param {string[]} [p.onlyIds]   restringe a estes IDs do cofre
 * @param {boolean} [p.force]      ignora a idade (ainda respeita minAgeDays)
 */
export function selectForRotation({ items, inventory, policy, connectors, now = new Date(), onlyIds = null, force = false }) {
  const byId = new Map(items.map((i) => [i.id, i]));
  const selected = [];
  const skipped = [];

  for (const entry of inventory) {
    if (onlyIds && !onlyIds.includes(entry.vaultItemId)) continue;
    const base = { vaultItemId: entry.vaultItemId, connector: entry.connector };

    if (entry.enabled === false) { skipped.push({ ...base, reason: SKIP.DISABLED }); continue; }

    const item = byId.get(entry.vaultItemId);
    if (!item) { skipped.push({ ...base, reason: SKIP.NOT_IN_VAULT }); continue; }
    if (item.type !== 1 || !item.login) { skipped.push({ ...base, name: item.name, reason: SKIP.NOT_LOGIN }); continue; }

    const connector = connectors[entry.connector];
    if (!connector) { skipped.push({ ...base, name: item.name, reason: SKIP.UNKNOWN_CONNECTOR }); continue; }
    try {
      connector.validate(entry.target ?? {});
    } catch (err) {
      skipped.push({ ...base, name: item.name, reason: `${SKIP.INVALID_TARGET}: ${err.message}` });
      continue;
    }

    const evaluation = evaluateItem(item, policy, now, entry.policy ?? {});
    if (evaluation.ageDays !== null && evaluation.ageDays < evaluation.minAgeDays) {
      skipped.push({ ...base, name: item.name, reason: SKIP.TOO_RECENT, evaluation });
      continue;
    }
    const due = evaluation.status === STATUS.EXPIRED || evaluation.status === STATUS.UNKNOWN;
    if (!due && !force) {
      skipped.push({ ...base, name: item.name, reason: SKIP.NOT_DUE, evaluation });
      continue;
    }

    selected.push({
      ...base,
      name: item.name,
      target: entry.target,
      groupKey: connector.groupKey(entry.target),
      evaluation,
    });
  }

  return { selected, skipped };
}

// Impressão digital do plano: o dry-run mostra este hash e a execução real
// exige o MESMO hash em --confirm. Assim, o que roda é exatamente o que foi
// revisado; se o cofre ou o inventário mudarem entre o dry-run e a
// execução, o hash muda e a execução é recusada.
export function planHash(selected) {
  const canonical = selected
    .map((s) => `${s.vaultItemId}|${s.connector}|${s.groupKey}`)
    .sort()
    .join("\n");
  return createHash("sha256").update(canonical).digest("hex").slice(0, 12);
}
