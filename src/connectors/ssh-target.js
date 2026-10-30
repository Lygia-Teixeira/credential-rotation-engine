import { SshPool } from "./ssh-session.js";

const HOST_RE = /^[A-Za-z0-9.-]{1,253}$/;
const AUTH = new Set(["key", "agent", "vault"]);

// Validação comum do bloco "ssh" de um alvo (login usado para conectar).
export function validateSshBlock(ssh) {
  if (!ssh || typeof ssh !== "object") throw new Error("bloco ssh ausente");
  if (!HOST_RE.test(ssh.host ?? "")) throw new Error("ssh.host inválido");
  if (ssh.port !== undefined && !(Number.isInteger(ssh.port) && ssh.port > 0 && ssh.port < 65536)) throw new Error("ssh.port inválida");
  if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(ssh.username ?? "")) throw new Error("ssh.username inválido");
  if (!AUTH.has(ssh.auth)) throw new Error(`ssh.auth deve ser um de: ${[...AUTH].join(", ")}`);
  if (ssh.auth === "vault" && !ssh.vaultItemId) throw new Error("ssh.auth=vault exige ssh.vaultItemId");
  for (const forbidden of ["password", "privateKey", "passphrase"]) {
    if (forbidden in ssh) throw new Error(`segredo inline (ssh.${forbidden}) não é aceito no inventário`);
  }
}

export const sshGroupKey = (target) => SshPool.key(target.ssh);

// Prefixo opcional de elevação. `sudo -n` falha em vez de pedir senha
// (nunca fica pendurado esperando input interativo).
export const sudoPrefix = (target) => (target.useSudo ? "sudo -n " : "");
