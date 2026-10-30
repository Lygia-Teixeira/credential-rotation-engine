import { readFile } from "node:fs/promises";
import { assertOnlyRotationFieldsChanged } from "./item-mutations.js";

/**
 * Cofre em memória carregado de um export JSON do Bitwarden (formato
 * "json" não criptografado). Usado no modo demonstração e nos testes.
 * Escritas ficam só em memória: o arquivo de origem nunca é alterado.
 *
 * ATENÇÃO: exports não criptografados contêm todas as senhas em texto
 * claro. Use apenas o export fictício de examples/ ou um export de
 * laboratório; em produção, use BitwardenCliVault.
 */
export class MemoryVault {
  constructor(items, { failWritesFor = new Set() } = {}) {
    this.items = new Map(items.map((i) => [i.id, structuredClone(i)]));
    this.failWritesFor = failWritesFor;
    this.writes = 0;
  }

  static async fromExport(file, opts) {
    const data = JSON.parse(await readFile(file, "utf8"));
    if (data.encrypted) throw new Error("export criptografado não suportado; use o formato JSON simples só em laboratório");
    const folders = new Map((data.folders ?? []).map((f) => [f.id, f.name]));
    const items = (data.items ?? []).map((i) => ({ ...i, folderName: folders.get(i.folderId) ?? null }));
    return new MemoryVault(items, opts);
  }

  async listItems() {
    return [...this.items.values()].map((i) => structuredClone(i));
  }

  async getItem(id) {
    const item = this.items.get(id);
    if (!item) throw new Error(`item ${id} não encontrado no cofre`);
    return structuredClone(item);
  }

  async getPassword(id) {
    return (await this.getItem(id)).login?.password ?? null;
  }

  async updateItem(id, mutate) {
    const before = await this.getItem(id);
    const after = mutate(structuredClone(before));
    assertOnlyRotationFieldsChanged(before, after);
    if (this.failWritesFor.has(id)) throw new Error("falha simulada de escrita no cofre");
    this.items.set(id, structuredClone({ ...after, revisionDate: new Date().toISOString() }));
    this.writes++;
    return after;
  }

  async close() {}
}
