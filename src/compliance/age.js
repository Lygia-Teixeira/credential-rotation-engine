const MS_PER_DAY = 24 * 60 * 60 * 1000;

export const STATUS = Object.freeze({
  EXPIRED: "expired",
  EXPIRING: "expiring",
  OK: "ok",
  UNKNOWN: "unknown",
});

export function daysSince(isoDate, now = new Date()) {
  const t = new Date(isoDate).getTime();
  if (Number.isNaN(t)) return null;
  return Math.max(0, Math.floor((now.getTime() - t) / MS_PER_DAY));
}

// Data que melhor representa "quando a senha foi trocada pela última vez".
// O Bitwarden expõe login.passwordRevisionDate (só muda quando a SENHA
// muda). revisionDate muda em qualquer edição (ex.: renomear o item), então
// é usado apenas como aproximação, sinalizada no relatório.
export function passwordChangedAt(item) {
  if (item?.login?.passwordRevisionDate) {
    return { date: item.login.passwordRevisionDate, source: "passwordRevisionDate", exact: true };
  }
  if (item?.creationDate) return { date: item.creationDate, source: "creationDate", exact: true };
  if (item?.revisionDate) return { date: item.revisionDate, source: "revisionDate", exact: false };
  return { date: null, source: "none", exact: false };
}

export function resolvePolicy(policy, override = {}) {
  return {
    maxAgeDays: override.maxAgeDays ?? policy.maxAgeDays ?? 90,
    warnDays: override.warnDays ?? policy.warnDays ?? 14,
    minAgeDays: override.minAgeDays ?? policy.minAgeDays ?? 0,
  };
}

/**
 * Avalia um item do cofre contra a política.
 * @returns {{status: string, ageDays: number|null, maxAgeDays: number, dateSource: string, exact: boolean}}
 */
export function evaluateItem(item, policy, now = new Date(), override = {}) {
  const p = resolvePolicy(policy, override);
  const changed = passwordChangedAt(item);
  const ageDays = changed.date ? daysSince(changed.date, now) : null;
  let status;
  if (ageDays === null) status = STATUS.UNKNOWN;
  else if (ageDays >= p.maxAgeDays) status = STATUS.EXPIRED;
  else if (ageDays >= p.maxAgeDays - p.warnDays) status = STATUS.EXPIRING;
  else status = STATUS.OK;
  return { status, ageDays, maxAgeDays: p.maxAgeDays, minAgeDays: p.minAgeDays, dateSource: changed.source, exact: changed.exact };
}

// Só itens do tipo Login (type 1) têm senha a ser avaliada.
export function isLoginItem(item) {
  return item?.type === 1 && item.login != null;
}

export function buildComplianceReport(items, policy, { now = new Date(), overrides = new Map() } = {}) {
  const rows = items.filter(isLoginItem).map((item) => ({
    id: item.id,
    name: item.name,
    folder: item.folderName ?? null,
    ...evaluateItem(item, policy, now, overrides.get(item.id) ?? {}),
  }));
  rows.sort((a, b) => (b.ageDays ?? Infinity) - (a.ageDays ?? Infinity));
  const count = (s) => rows.filter((r) => r.status === s).length;
  return {
    generatedAt: now.toISOString(),
    policy: resolvePolicy(policy),
    totals: {
      total: rows.length,
      expired: count(STATUS.EXPIRED),
      expiring: count(STATUS.EXPIRING),
      ok: count(STATUS.OK),
      unknown: count(STATUS.UNKNOWN),
    },
    rows,
  };
}
