// Agrupa itens pelo alvo de conexão (ex.: host:porta:usuário SSH). Itens
// do mesmo grupo rodam em sequência, sobre a mesma conexão; grupos
// diferentes rodam em paralelo. Isso evita abrir dezenas de conexões
// simultâneas no mesmo host — padrão que dispara fail2ban/IDS e pode
// bloquear o IP da própria automação.
export function groupBy(items, keyFn) {
  const groups = new Map();
  for (const item of items) {
    const k = keyFn(item);
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(item);
  }
  return [...groups.values()];
}

// Executa funções assíncronas com no máximo `limit` em voo. Preserva a
// ordem dos resultados. Sem dependência externa.
export async function runWithConcurrency(tasks, limit) {
  if (!Number.isInteger(limit) || limit < 1) throw new RangeError("limit deve ser inteiro >= 1");
  const results = new Array(tasks.length);
  let next = 0;
  async function worker() {
    while (next < tasks.length) {
      const i = next++;
      results[i] = await tasks[i]();
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, tasks.length) }, worker));
  return results;
}
