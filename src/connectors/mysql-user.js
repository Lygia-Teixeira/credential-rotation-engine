import { assertMysqlAccount, shellQuote, sqlStringLiteral } from "../security/shell.js";
import { execRemote } from "./ssh-session.js";
import { validateSshBlock, sshGroupKey, sudoPrefix } from "./ssh-target.js";

/**
 * Conector: senha de conta MySQL/MariaDB, via SSH no host do banco.
 * A porta 3306 não precisa ficar exposta: o cliente `mysql` roda local.
 *
 * target:
 *   ssh:     { host, port?, username, auth, hostKeySha256, vaultItemId? }
 *   account: { user, host? = "localhost" }  -> 'user'@'host'
 *   adminDefaultsFile?: caminho REMOTO de um arquivo de opções do MySQL
 *                      (ex.: /root/.my.cnf, chmod 600). Se omitido, usa a
 *                      autenticação por unix_socket do usuário do SO.
 *   useSudo?: true para rodar `mysql` com `sudo -n`
 *
 * O SQL (que contém a senha nova) vai por STDIN do cliente mysql — nunca
 * via `-e '...'`, que deixaria a senha em argv/`ps`. A senha do admin do
 * MySQL nunca aparece: vem do arquivo de opções ou do socket.
 */
const PATH_RE = /^\/[A-Za-z0-9._/-]{1,255}$/;

function mysqlCommand(target) {
  const defaults = target.adminDefaultsFile ? ` --defaults-extra-file=${shellQuote(target.adminDefaultsFile)}` : "";
  // --defaults-extra-file precisa ser a primeira opção do cliente mysql.
  return `${sudoPrefix(target)}mysql${defaults} --batch --skip-column-names`;
}

export const mysqlUser = {
  type: "mysql-user",

  validate(target) {
    validateSshBlock(target.ssh);
    const account = target.account ?? {};
    assertMysqlAccount(account.user, account.host ?? "localhost");
    if (target.adminDefaultsFile !== undefined && !PATH_RE.test(target.adminDefaultsFile)) {
      throw new Error("adminDefaultsFile deve ser caminho absoluto simples");
    }
  },

  groupKey: sshGroupKey,

  async precheck(target, ctx) {
    const { user, host = "localhost" } = target.account;
    const client = await ctx.ssh.get(target.ssh);
    const sql = `SELECT COUNT(*) FROM mysql.user WHERE User = ${sqlStringLiteral(user)} AND Host = ${sqlStringLiteral(host)};\n`;
    const r = await execRemote(client, mysqlCommand(target), { stdin: sql });
    if (r.code !== 0) throw new Error(`precheck: cliente mysql falhou (code ${r.code})`);
    if (r.stdout.trim() !== "1") throw new Error(`precheck: conta '${user}'@'${host}' não encontrada`);
    return { detail: `conta '${user}'@'${host}' existe em ${target.ssh.host}` };
  },

  async apply(target, newPassword, ctx) {
    const { user, host = "localhost" } = target.account;
    const client = await ctx.ssh.get(target.ssh);
    // ALTER USER já recarrega privilégios; FLUSH PRIVILEGES é desnecessário.
    const sql = `ALTER USER ${sqlStringLiteral(user)}@${sqlStringLiteral(host)} IDENTIFIED BY ${sqlStringLiteral(newPassword)};\n`;
    const r = await execRemote(client, mysqlCommand(target), { stdin: sql });
    if (r.code !== 0) throw new Error(`ALTER USER retornou code ${r.code}`);
    return { detail: `senha de '${user}'@'${host}' trocada em ${target.ssh.host}` };
  },
};
