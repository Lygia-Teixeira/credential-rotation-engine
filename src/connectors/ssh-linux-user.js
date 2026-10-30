import { assertUnixUsername, shellQuote } from "../security/shell.js";
import { execRemote } from "./ssh-session.js";
import { validateSshBlock, sshGroupKey, sudoPrefix } from "./ssh-target.js";

/**
 * Conector: senha de usuário Linux local, via SSH + chpasswd.
 *
 * target:
 *   ssh:      { host, port?, username, auth, hostKeySha256, vaultItemId? }
 *   user:     usuário cuja senha será trocada (pode diferir de ssh.username)
 *   useSudo?: true para executar chpasswd com `sudo -n`
 *
 * A linha "usuario:senha" vai por STDIN do chpasswd — nunca por `echo` na
 * linha de comando, e sem pty (pty ecoa a entrada para a saída/log).
 */
export const sshLinuxUser = {
  type: "ssh-linux-user",

  validate(target) {
    validateSshBlock(target.ssh);
    assertUnixUsername(target.user);
  },

  groupKey: sshGroupKey,

  async precheck(target, ctx) {
    const client = await ctx.ssh.get(target.ssh);
    const user = shellQuote(target.user);
    const cmd = `id -u -- ${user} >/dev/null && command -v chpasswd >/dev/null && ${sudoPrefix(target)}test -w /etc/shadow`;
    const r = await execRemote(client, cmd);
    if (r.code !== 0) throw new Error(`precheck falhou (code ${r.code}): usuário inexistente, chpasswd ausente ou sem privilégio`);
    return { detail: `usuário ${target.user} existe em ${target.ssh.host}; chpasswd disponível` };
  },

  async apply(target, newPassword, ctx) {
    if (/[\r\n:]/.test(newPassword)) throw new Error("senha contém caractere proibido para chpasswd");
    const client = await ctx.ssh.get(target.ssh);
    const r = await execRemote(client, `${sudoPrefix(target)}chpasswd`, { stdin: `${target.user}:${newPassword}\n` });
    if (r.code !== 0) throw new Error(`chpasswd retornou code ${r.code}`);
    return { detail: `senha de ${target.user}@${target.ssh.host} trocada` };
  },
};
