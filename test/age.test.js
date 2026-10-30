import { test } from "node:test";
import assert from "node:assert/strict";
import { daysSince, evaluateItem, passwordChangedAt, buildComplianceReport, STATUS } from "../src/compliance/age.js";

const NOW = new Date("2026-10-01T12:00:00Z");
const policy = { maxAgeDays: 90, warnDays: 14, minAgeDays: 1 };
const item = (pwRev, extra = {}) => ({ id: "x", type: 1, name: "x", login: { password: "p", passwordRevisionDate: pwRev }, ...extra });

test("daysSince arredonda para baixo e nunca é negativo", () => {
  assert.equal(daysSince("2026-09-30T12:00:00Z", NOW), 1);
  assert.equal(daysSince("2026-09-30T12:00:01Z", NOW), 0);
  assert.equal(daysSince("2026-12-01T00:00:00Z", NOW), 0);
  assert.equal(daysSince("não é data", NOW), null);
});

test("status por faixa da política", () => {
  assert.equal(evaluateItem(item("2026-07-03T12:00:00Z"), policy, NOW).status, STATUS.EXPIRED); // 90 dias
  assert.equal(evaluateItem(item("2026-07-04T12:00:00Z"), policy, NOW).status, STATUS.EXPIRING); // 89
  assert.equal(evaluateItem(item("2026-07-17T12:00:00Z"), policy, NOW).status, STATUS.EXPIRING); // 76
  assert.equal(evaluateItem(item("2026-07-18T12:00:00Z"), policy, NOW).status, STATUS.OK); // 75
});

test("override por item tem prioridade sobre a política global", () => {
  const r = evaluateItem(item("2026-08-01T12:00:00Z"), policy, NOW, { maxAgeDays: 60 });
  assert.equal(r.maxAgeDays, 60);
  assert.equal(r.status, STATUS.EXPIRED);
});

test("fonte da data: passwordRevisionDate > creationDate > revisionDate (aproximado)", () => {
  assert.equal(passwordChangedAt(item("2026-01-01T00:00:00Z")).source, "passwordRevisionDate");
  const created = { login: {}, creationDate: "2025-01-01T00:00:00Z", revisionDate: "2026-09-01T00:00:00Z" };
  assert.deepEqual(passwordChangedAt(created), { date: "2025-01-01T00:00:00Z", source: "creationDate", exact: true });
  assert.equal(passwordChangedAt({ login: {}, revisionDate: "2026-09-01T00:00:00Z" }).exact, false);
  assert.equal(evaluateItem({ login: {} }, policy, NOW).status, STATUS.UNKNOWN);
});

test("relatório ignora itens que não são Login e totaliza por status", () => {
  const items = [
    item("2026-01-01T00:00:00Z", { id: "a" }),
    item("2026-09-20T00:00:00Z", { id: "b" }),
    { id: "n", type: 2, name: "nota", secureNote: {} },
  ];
  const r = buildComplianceReport(items, policy, { now: NOW });
  assert.equal(r.totals.total, 2);
  assert.equal(r.totals.expired, 1);
  assert.equal(r.totals.ok, 1);
  assert.equal(r.rows[0].id, "a", "mais antigo primeiro");
});
