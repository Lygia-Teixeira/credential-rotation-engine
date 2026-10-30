import { assertConnector } from "./interface.js";
import { sshLinuxUser } from "./ssh-linux-user.js";
import { mysqlUser } from "./mysql-user.js";

export function defaultConnectors() {
  return Object.fromEntries([sshLinuxUser, mysqlUser].map((c) => [c.type, assertConnector(c)]));
}

/**
 * Versão simulada de um registro de conectores, para o modo demonstração:
 * mantém validate()/groupKey() reais (a configuração do inventário é
 * validada de verdade), mas precheck()/apply() não abrem conexão nenhuma.
 * O campo `target.simulate` provoca falhas para demonstrar rollback:
 *   "precheck-fail" | "apply-fail" | "apply-timeout"
 */
export function simulatedConnectors(real = defaultConnectors(), { delayMs = 50 } = {}) {
  const wait = () => new Promise((r) => setTimeout(r, delayMs));
  const wrap = (c) => ({
    type: c.type,
    validate: c.validate,
    groupKey: c.groupKey,
    async precheck(target) {
      await wait();
      if (target.simulate === "precheck-fail") throw new Error("[simulado] conta não encontrada no alvo");
      return { detail: `[simulado] alvo ${c.groupKey(target)} pronto` };
    },
    async apply(target) {
      await wait();
      if (target.simulate === "apply-fail") throw new Error("[simulado] alvo recusou a troca de senha");
      if (target.simulate === "apply-timeout") {
        throw Object.assign(new Error("[simulado] timeout aguardando resposta do alvo"), { outcomeUnknown: true });
      }
      return { detail: `[simulado] senha trocada em ${c.groupKey(target)}` };
    },
  });
  return Object.fromEntries(Object.entries(real).map(([k, c]) => [k, wrap(c)]));
}
