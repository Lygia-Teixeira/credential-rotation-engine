import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

/**
 * Pool mínimo de conexões SSH (ssh2), uma por host:porta:usuário.
 * A chave do pool nunca contém segredo.
 *
 * Autenticação do LOGIN SSH (declarada no inventário, sem segredo nele):
 *   { "auth": "key" }                     -> CRE_SSH_KEY_PATH (+ passphrase opcional)
 *   { "auth": "agent" }                   -> SSH_AUTH_SOCK
 *   { "auth": "vault", "vaultItemId": "" } -> senha lida do próprio cofre em runtime
 *
 * Verificação de host key é obrigatória: o inventário traz a impressão
 * digital SHA256 esperada (a mesma de `ssh-keygen -lf`). Sem isso, um
 * MITM receberia a senha nova em texto claro dentro do canal.
 */
export class SshPool {
  constructor({ vault, env = process.env, clientFactory } = {}) {
    this.vault = vault;
    this.env = env;
    this.clientFactory = clientFactory;
    this.conns = new Map();
  }

  static key(ssh) {
    return `${ssh.host}:${ssh.port ?? 22}:${ssh.username}`;
  }

  async get(ssh) {
    const k = SshPool.key(ssh);
    if (!this.conns.has(k)) {
      const p = this.#connect(ssh).catch((err) => {
        this.conns.delete(k);
        throw err;
      });
      this.conns.set(k, p);
    }
    return this.conns.get(k);
  }

  async #authOptions(ssh) {
    switch (ssh.auth) {
      case "key":
        return {
          privateKey: readFileSync(this.env.CRE_SSH_KEY_PATH),
          passphrase: this.env.CRE_SSH_KEY_PASSPHRASE || undefined,
        };
      case "agent":
        return { agent: this.env.SSH_AUTH_SOCK };
      case "vault": {
        const password = await this.vault.getPassword(ssh.vaultItemId);
        if (!password) throw new Error(`item ${ssh.vaultItemId} sem senha para login SSH`);
        return { password };
      }
      default:
        throw new Error(`auth SSH desconhecido: ${ssh.auth}`);
    }
  }

  async #connect(ssh) {
    const { Client } = this.clientFactory ? { Client: this.clientFactory } : await import("ssh2");
    const auth = await this.#authOptions(ssh);
    const skipHostKey = this.env.CRE_INSECURE_SKIP_HOSTKEY === "1";
    const expected = ssh.hostKeySha256?.replace(/^SHA256:/, "");
    if (!expected && !skipHostKey) throw new Error(`hostKeySha256 ausente para ${ssh.host}`);

    return new Promise((resolve, reject) => {
      const client = new Client();
      client
        .on("ready", () => {
          // Erros tardios (ex.: ECONNRESET entre itens) não podem derrubar o
          // processo inteiro como 'error' sem listener.
          client.on("error", () => this.conns.delete(SshPool.key(ssh)));
          resolve(client);
        })
        .on("error", reject)
        .connect({
          host: ssh.host,
          port: ssh.port ?? 22,
          username: ssh.username,
          readyTimeout: 15000,
          hostVerifier: (key) => {
            if (skipHostKey) return true;
            const fp = createHash("sha256").update(key).digest("base64").replace(/=+$/, "");
            return fp === expected;
          },
          ...auth,
        });
    });
  }

  async closeAll() {
    const conns = [...this.conns.values()];
    this.conns.clear();
    await Promise.all(conns.map(async (p) => (await p.catch(() => null))?.end()));
  }
}

/**
 * Executa um comando remoto SEM pty, enviando `stdin` pelo canal.
 * Segredos devem ir sempre por stdin: não aparecem em `ps`, no histórico do
 * shell nem em logs de auditoria de comandos (ex.: auditd execve).
 */
export function execRemote(client, command, { stdin, timeoutMs = 30000 } = {}) {
  return new Promise((resolve, reject) => {
    client.exec(command, { pty: false }, (err, stream) => {
      if (err) return reject(err);
      let stdout = "";
      let stderr = "";
      const timer = setTimeout(() => {
        stream.close();
        reject(Object.assign(new Error(`timeout após ${timeoutMs}ms`), { outcomeUnknown: true }));
      }, timeoutMs);
      stream.on("data", (d) => (stdout += d));
      stream.stderr.on("data", (d) => (stderr += d));
      stream.on("close", (code) => {
        clearTimeout(timer);
        resolve({ code, stdout, stderr });
      });
      stream.end(stdin ?? "");
    });
  });
}
