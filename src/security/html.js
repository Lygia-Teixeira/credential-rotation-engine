// Nomes de itens do cofre são texto livre digitado por pessoas: sempre
// escapar antes de interpolar em HTML (evita XSS armazenado no relatório).
const MAP = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

export function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => MAP[c]);
}
