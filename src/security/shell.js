// Escape para shell POSIX: envolve o valor em aspas simples e troca cada
// aspa simples interna por '\'' (fecha, aspa literal escapada, reabre).
// Dentro de aspas simples nada é interpretado ($, `, \, ;, |, etc.).
export function shellQuote(value) {
  const s = String(value);
  if (s.includes("\0")) throw new TypeError("valor contém byte nulo");
  return `'${s.replace(/'/g, "'\\''")}'`;
}

// Allowlist para nomes de usuário Linux (padrão do useradd/shadow-utils).
// Escape é a segunda linha de defesa; validar a entrada é a primeira.
const UNIX_USER_RE = /^[a-z_][a-z0-9_-]{0,31}$/;

export function assertUnixUsername(name) {
  if (typeof name !== "string" || !UNIX_USER_RE.test(name)) {
    throw new Error(`nome de usuário Linux inválido: ${JSON.stringify(name)}`);
  }
  return name;
}

// Usuário/host MySQL: allowlist conservadora (letras, dígitos, _ . - % e
// hostname). Rejeitar cedo é melhor que confiar só no escape SQL.
const MYSQL_USER_RE = /^[A-Za-z0-9_.-]{1,32}$/;
const MYSQL_HOST_RE = /^[A-Za-z0-9_.%:-]{1,255}$/;

export function assertMysqlAccount(user, host) {
  if (typeof user !== "string" || !MYSQL_USER_RE.test(user)) {
    throw new Error(`usuário MySQL inválido: ${JSON.stringify(user)}`);
  }
  if (typeof host !== "string" || !MYSQL_HOST_RE.test(host)) {
    throw new Error(`host da conta MySQL inválido: ${JSON.stringify(host)}`);
  }
}

// Literal de string SQL para MySQL/MariaDB em modo padrão (barra invertida
// é caractere de escape). Escapa \ primeiro, depois aspas simples.
export function sqlStringLiteral(value) {
  const s = String(value);
  if (s.includes("\0")) throw new TypeError("valor contém byte nulo");
  return `'${s.replace(/\\/g, "\\\\").replace(/'/g, "''")}'`;
}
