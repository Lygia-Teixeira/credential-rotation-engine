import { appendFile, mkdir, readFile } from "node:fs/promises";
import path from "node:path";

// Campos permitidos no histórico. Allowlist (e não blocklist) garante que
// um campo novo com segredo nunca vaze por acidente para o arquivo.
const ALLOWED = ["ts", "runId", "operator", "vaultItemId", "name", "connector", "groupKey", "outcome", "phase", "detail", "needsReconciliation"];

// Remove qualquer coisa que pareça segredo do texto livre (mensagens de
// erro de ferramentas remotas às vezes ecoam a linha de comando).
export function redact(text, secrets = []) {
  let out = String(text ?? "");
  for (const s of secrets) {
    if (s && s.length >= 4) out = out.split(s).join("[REDACTED]");
  }
  return out.slice(0, 500);
}

export function toHistoryRecord(event) {
  const rec = {};
  for (const k of ALLOWED) if (event[k] !== undefined) rec[k] = event[k];
  return rec;
}

export class RotationHistory {
  constructor(file) {
    this.file = file;
  }

  // JSON Lines, append-only: cada rotação real vira uma linha. Não guarda
  // senha, hash de senha nem sessão do cofre.
  async append(event) {
    await mkdir(path.dirname(this.file), { recursive: true });
    const line = JSON.stringify(toHistoryRecord({ ts: new Date().toISOString(), ...event })) + "\n";
    await appendFile(this.file, line, { encoding: "utf8", mode: 0o600 });
  }

  async readAll() {
    try {
      const raw = await readFile(this.file, "utf8");
      return raw.split("\n").filter(Boolean).map((l) => JSON.parse(l));
    } catch (err) {
      if (err.code === "ENOENT") return [];
      throw err;
    }
  }
}
