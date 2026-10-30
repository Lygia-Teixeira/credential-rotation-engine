import { isDeepStrictEqual } from "node:util";

// Campo customizado oculto (type 1 = hidden) usado como "área de staging"
// da senha nova durante a rotação. Ver README, "Ordem da rotação".
export const PENDING_FIELD = "rotation:pending-password";
const HIDDEN_FIELD = 1;
const MAX_PASSWORD_HISTORY = 5;

const clone = (o) => structuredClone(o);

export function getPending(item) {
  return item.fields?.find((f) => f.name === PENDING_FIELD)?.value ?? null;
}

// Fase 1: grava a senha nova num campo oculto, sem tocar login.password.
export function stagePending(item, newPassword) {
  const next = clone(item);
  next.fields = (next.fields ?? []).filter((f) => f.name !== PENDING_FIELD);
  next.fields.push({ name: PENDING_FIELD, value: newPassword, type: HIDDEN_FIELD, linkedId: null });
  return next;
}

// Rollback da fase 1 (o alvo não mudou): remove o campo pendente.
export function clearPending(item) {
  const next = clone(item);
  next.fields = (next.fields ?? []).filter((f) => f.name !== PENDING_FIELD);
  return next;
}

// Fase 3: promove a senha nova para login.password, move a antiga para o
// passwordHistory (mesmo comportamento dos clientes oficiais) e remove o
// campo pendente.
export function commitPassword(item, newPassword, now = new Date()) {
  const next = clearPending(item);
  const old = next.login.password;
  next.login.password = newPassword;
  next.login.passwordRevisionDate = now.toISOString();
  if (old) {
    next.passwordHistory = [{ lastUsedDate: now.toISOString(), password: old }, ...(next.passwordHistory ?? [])].slice(0, MAX_PASSWORD_HISTORY);
  }
  return next;
}

function normalize(item) {
  const n = clone(item);
  if (n.login) {
    delete n.login.password;
    delete n.login.passwordRevisionDate;
  }
  delete n.passwordHistory;
  delete n.revisionDate;
  n.fields = (n.fields ?? []).filter((f) => f.name !== PENDING_FIELD);
  if (n.fields.length === 0) delete n.fields;
  return n;
}

/**
 * Trava de segurança executada em memória ANTES de qualquer escrita no
 * cofre: o item modificado só pode diferir do original nos campos que a
 * rotação controla (login.password, passwordRevisionDate, passwordHistory
 * e o campo pendente). Qualquer outra diferença indica bug de conector ou
 * de mutação e aborta a gravação — URI, usuário, TOTP, notas e campos de
 * terceiros nunca são alterados.
 */
export function assertOnlyRotationFieldsChanged(before, after) {
  if (!isDeepStrictEqual(normalize(before), normalize(after))) {
    throw new Error("trava de segurança: a mutação alteraria campos fora do escopo da rotação; gravação abortada");
  }
  const prev = before.passwordHistory ?? [];
  const next = after.passwordHistory ?? [];
  const unchanged = isDeepStrictEqual(prev, next);
  const prepended = next.length >= 1 && isDeepStrictEqual(next.slice(1), prev.slice(0, next.length - 1));
  if (!unchanged && !prepended) {
    throw new Error("trava de segurança: passwordHistory foi reescrito em vez de receber uma entrada nova");
  }
}
