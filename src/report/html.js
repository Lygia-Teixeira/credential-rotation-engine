import { escapeHtml as e } from "../security/html.js";

const LABEL = { expired: "Vencida", expiring: "Vence em breve", ok: "Em dia", unknown: "Sem data" };

/**
 * Relatório de compliance em HTML estático (sem JS, sem recursos externos).
 * Nenhum segredo entra aqui: só nome, pasta, idade e status.
 */
export function renderComplianceHtml(report) {
  const rows = report.rows
    .map(
      (r) => `<tr class="${e(r.status)}">
  <td>${e(r.name)}</td>
  <td>${e(r.folder ?? "")}</td>
  <td class="num">${r.ageDays ?? "-"}${r.exact ? "" : " *"}</td>
  <td class="num">${r.maxAgeDays}</td>
  <td>${e(LABEL[r.status] ?? r.status)}</td>
</tr>`
    )
    .join("\n");

  const t = report.totals;
  return `<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Compliance de credenciais</title>
<style>
  :root { --fg:#1b1f24; --muted:#5b6470; --line:#d8dde3; --bad:#b42318; --warn:#b54708; --good:#067647; --bg:#fff; }
  @media (prefers-color-scheme: dark) { :root { --fg:#e6e9ed; --muted:#9aa4b0; --line:#30363d; --bad:#f97066; --warn:#fdb022; --good:#47cd89; --bg:#0d1117; } }
  body { font: 14px/1.5 system-ui, sans-serif; color: var(--fg); background: var(--bg); margin: 0 auto; max-width: 960px; padding: 24px 16px; }
  h1 { font-size: 20px; margin: 0 0 4px; }
  p.meta { color: var(--muted); margin: 0 0 16px; }
  .totals { display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 16px; }
  .totals div { border: 1px solid var(--line); border-radius: 8px; padding: 8px 12px; min-width: 110px; }
  .totals b { display: block; font-size: 20px; }
  .wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; }
  th, td { border-bottom: 1px solid var(--line); padding: 6px 8px; text-align: left; }
  td.num { text-align: right; font-variant-numeric: tabular-nums; }
  tr.expired td:last-child { color: var(--bad); font-weight: 600; }
  tr.expiring td:last-child { color: var(--warn); font-weight: 600; }
  tr.ok td:last-child { color: var(--good); }
  small { color: var(--muted); }
</style>
</head>
<body>
<h1>Compliance de credenciais</h1>
<p class="meta">Gerado em ${e(report.generatedAt)} · política: máx. ${report.policy.maxAgeDays} dias, aviso ${report.policy.warnDays} dias</p>
<div class="totals">
  <div><b>${t.total}</b>itens</div>
  <div><b>${t.expired}</b>vencidas</div>
  <div><b>${t.expiring}</b>vencem em breve</div>
  <div><b>${t.ok}</b>em dia</div>
  <div><b>${t.unknown}</b>sem data</div>
</div>
<div class="wrap">
<table>
<thead><tr><th>Item</th><th>Pasta</th><th>Idade (dias)</th><th>Limite</th><th>Status</th></tr></thead>
<tbody>
${rows}
</tbody>
</table>
</div>
<p><small>* idade aproximada: o item não tem passwordRevisionDate, foi usada a data da última edição.</small></p>
</body>
</html>
`;
}
