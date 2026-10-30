/**
 * Contrato de um conector de rotação.
 *
 * Um conector sabe trocar UMA senha num sistema de destino. Ele não sabe
 * nada de cofre, histórico, lote ou confirmação — isso é do motor
 * (src/rotation/engine.js). Isso mantém cada conector pequeno e auditável.
 *
 * @typedef {object} Connector
 * @property {string} type
 *   Identificador usado no inventário (ex.: "ssh-linux-user").
 * @property {(target: object) => void} validate
 *   Validação PURA da configuração do alvo (sem rede). Lança Error se algo
 *   estiver inválido. Deve usar allowlist para nomes que vão parar em
 *   comandos (usuário, host, banco).
 * @property {(target: object) => string} groupKey
 *   Chave de agrupamento de conexão. Itens com a mesma chave rodam em
 *   sequência sobre a mesma conexão. Nunca inclua segredos.
 * @property {(target: object, ctx: ConnectorContext) => Promise<{detail: string}>} precheck
 *   Verificação SOMENTE LEITURA usada no dry-run e antes de cada execução
 *   real: conecta, confirma que a conta existe e que há privilégio. Lança
 *   Error se o alvo não estiver pronto.
 * @property {(target: object, newPassword: string, ctx: ConnectorContext) => Promise<{detail: string}>} apply
 *   Aplica a senha nova. Regras: segredo SEMPRE por stdin/corpo de
 *   requisição, nunca em argumento de linha de comando ou URL; sem pty;
 *   lançar Error com `outcomeUnknown: true` quando não for possível saber
 *   se a troca aconteceu (ex.: timeout), para o motor não fazer rollback
 *   às cegas.
 *
 * @typedef {object} ConnectorContext
 * @property {import("./ssh-session.js").SshPool} ssh  Pool de conexões SSH.
 *
 * ---------------------------------------------------------------------
 * Esboços de conectores não implementados nesta versão de referência
 * ---------------------------------------------------------------------
 *
 * whm-account (conta de hospedagem cPanel via WHM API 1)
 *   target: { ssh: {...}, account: "nomeconta" }   ou   { apiUrl, tokenVaultItemId, account }
 *   precheck: `whmapi1 --output=json accountsummary user=<conta>` e checar
 *             metadata.result === 1 (o exit code é 0 mesmo em erro de negócio).
 *   apply:    via API HTTP com token de API (POST, senha no corpo, TLS
 *             verificado) é preferível a SSH, porque `whmapi1 passwd
 *             password=...` coloca a senha em argv. Sempre validar
 *             metadata.result no JSON de resposta.
 *
 * wordpress-admin (usuário administrador do WordPress)
 *   target: { ssh: {...}, docroot: "/home/conta/public_html", wpUser: "admin", phpBinary? }
 *   precheck: `wp user get <login> --field=ID` com --path=<docroot>, rodando
 *             como o dono do site (não root, ou usar --allow-root conscientemente).
 *   apply:    `wp eval-file -` lendo a senha por stdin e chamando
 *             wp_set_password(), em vez de `wp user update --user_pass=...`
 *             (que expõe a senha em argv). Em hosts com MultiPHP, invocar o
 *             binário PHP da versão do site explicitamente.
 *   atenção:  wp_set_password() invalida as sessões do usuário (efeito desejado).
 *
 * http-api-key (API genérica que aceita rotação de segredo)
 *   apply: POST com o segredo no corpo JSON, Authorization lido do cofre,
 *          allowlist de hosts de destino, sem seguir redirects.
 */
export const REQUIRED_METHODS = ["validate", "groupKey", "precheck", "apply"];

export function assertConnector(c) {
  if (!c || typeof c.type !== "string") throw new TypeError("conector sem type");
  for (const m of REQUIRED_METHODS) {
    if (typeof c[m] !== "function") throw new TypeError(`conector ${c.type} sem método ${m}()`);
  }
  return c;
}
