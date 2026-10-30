import path from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function intEnv(env, name, fallback) {
  const raw = env[name];
  if (raw === undefined || raw === "") return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0) throw new Error(`${name} deve ser inteiro >= 0`);
  return n;
}

export function loadConfig(env = process.env) {
  return {
    policy: {
      maxAgeDays: intEnv(env, "CRE_MAX_AGE_DAYS", 90),
      warnDays: intEnv(env, "CRE_WARN_DAYS", 14),
      minAgeDays: intEnv(env, "CRE_MIN_AGE_DAYS", 1),
    },
    concurrency: Math.max(1, intEnv(env, "CRE_CONCURRENCY", 3)),
    historyFile: path.resolve(ROOT, env.CRE_HISTORY_FILE || "data/rotation-history.jsonl"),
    operator: env.CRE_OPERATOR && env.CRE_OPERATOR !== "CHANGE_ME" ? env.CRE_OPERATOR : null,
  };
}

// Modo demonstração: dados fictícios de examples/, conectores simulados e
// data "congelada" para que o hash do plano e as idades sejam reproduzíveis.
export const DEMO = {
  exportFile: path.join(ROOT, "examples", "vault-export.sample.json"),
  inventoryFile: path.join(ROOT, "examples", "inventory.sample.json"),
  historyFile: path.join(ROOT, "data", "demo-rotation-history.jsonl"),
  now: new Date("2026-10-01T12:00:00Z"),
};
