import { spawn } from "node:child_process";
import { assertOnlyRotationFieldsChanged } from "./item-mutations.js";

/**
 * Adaptador para o Bitwarden CLI oficial (`bw`), compatível com Bitwarden
 * e Vaultwarden. Por que o CLI e não a API direta: o cofre é
 * zero-knowledge; ler/escrever itens exige derivar chaves (PBKDF2/Argon2,
 * HKDF, AES) — reimplementar isso é arriscado. O CLI já faz.
 *
 * Decisões de segurança:
 *  - A sessão (BW_SESSION) vem do ambiente; a senha mestra nunca passa por
 *    este processo. Quem executa desbloqueia antes: `bw unlock --raw`.
 *  - spawn sem shell: argumentos não são interpretados por shell local.
 *  - O JSON do item (que contém a senha) vai por STDIN para `bw encode` e
 *    `bw edit`, nunca como argumento — argumentos aparecem em `ps`.
 *  - Use uma conta de serviço com acesso só às coleções rotacionáveis.
 */
export class BitwardenCliVault {
  constructor({ bin = process.env.BW_BIN || "bw", session = process.env.BW_SESSION } = {}) {
    if (!session) throw new Error("BW_SESSION não definido. Rode: export BW_SESSION=\"$(bw unlock --raw)\"");
    this.bin = bin;
    this.session = session;
  }

  run(args, input) {
    return new Promise((resolve, reject) => {
      const proc = spawn(this.bin, args, {
        shell: false,
        env: { ...process.env, BW_SESSION: this.session, BW_NOINTERACTION: "true" },
        stdio: ["pipe", "pipe", "pipe"],
      });
      let out = "";
      let err = "";
      proc.stdout.on("data", (d) => (out += d));
      proc.stderr.on("data", (d) => (err += d));
      proc.on("error", reject);
      proc.on("close", (code) => {
        // Não inclui stdout no erro: pode conter o item descriptografado.
        if (code !== 0) reject(new Error(`bw ${args[0]} falhou (code ${code}): ${err.trim().slice(0, 300)}`));
        else resolve(out.trim());
      });
      if (input !== undefined) proc.stdin.end(input);
      else proc.stdin.end();
    });
  }

  async sync() {
    await this.run(["sync"]);
  }

  async listItems() {
    await this.sync();
    const [items, folders] = await Promise.all([this.run(["list", "items"]), this.run(["list", "folders"])]);
    const folderNames = new Map(JSON.parse(folders).map((f) => [f.id, f.name]));
    return JSON.parse(items).map((i) => ({ ...i, folderName: folderNames.get(i.folderId) ?? null }));
  }

  async getItem(id) {
    return JSON.parse(await this.run(["get", "item", id]));
  }

  async getPassword(id) {
    return (await this.getItem(id)).login?.password ?? null;
  }

  // Lê o estado atual (não um cache), aplica a mutação, valida com a trava
  // de segurança e grava. Releitura imediata evita sobrescrever edições
  // feitas por outra pessoa entre o dry-run e a execução.
  async updateItem(id, mutate) {
    await this.sync();
    const before = await this.getItem(id);
    const after = mutate(structuredClone(before));
    assertOnlyRotationFieldsChanged(before, after);
    const encoded = await this.run(["encode"], JSON.stringify(after));
    await this.run(["edit", "item", id], encoded);
    return after;
  }

  async close() {
    // Não executa `bw lock` aqui: a sessão pertence a quem desbloqueou.
  }
}
