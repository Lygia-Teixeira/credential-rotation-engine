import { randomBytes } from "node:crypto";

// Conjuntos de caracteres. Aspas, crase, barra invertida, $ e espaço ficam
// de fora de propósito: a senha nova atravessa shell remoto, SQL e
// arquivos de configuração. Mesmo com escape correto em cada camada,
// excluir esses caracteres reduz a chance de quebra em sistemas legados
// que não tratam bem metacaracteres (defesa em profundidade). A perda de
// entropia é compensada pelo tamanho padrão (32 caracteres ≈ 200 bits).
export const CHARSETS = Object.freeze({
  lower: "abcdefghijklmnopqrstuvwxyz",
  upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  digits: "0123456789",
  // Sem ":" porque chpasswd usa "usuario:senha" como formato de linha.
  symbols: "-_.~!@#%^*+=,",
});

export const MIN_LENGTH = 16;
export const MAX_LENGTH = 128;

// Inteiro uniforme em [0, max) usando crypto.randomBytes com rejection
// sampling: descarta bytes >= maior múltiplo de `max` abaixo de 256 para
// não introduzir viés de módulo (o erro clássico de `byte % max`).
function uniformIndex(max, nextByte) {
  if (max <= 0 || max > 256) throw new RangeError("max fora do intervalo (1..256)");
  const limit = 256 - (256 % max);
  for (;;) {
    const b = nextByte();
    if (b < limit) return b % max;
  }
}

function byteStream() {
  let pool = randomBytes(64);
  let pos = 0;
  return () => {
    if (pos >= pool.length) {
      pool = randomBytes(64);
      pos = 0;
    }
    return pool[pos++];
  };
}

/**
 * Gera uma senha forte com pelo menos um caractere de cada classe.
 * @param {{length?: number, symbols?: boolean}} [opts]
 */
export function generatePassword({ length = 32, symbols = true } = {}) {
  if (!Number.isInteger(length) || length < MIN_LENGTH || length > MAX_LENGTH) {
    throw new RangeError(`length deve ser inteiro entre ${MIN_LENGTH} e ${MAX_LENGTH}`);
  }
  const classes = [CHARSETS.lower, CHARSETS.upper, CHARSETS.digits];
  if (symbols) classes.push(CHARSETS.symbols);
  const alphabet = classes.join("");
  const next = byteStream();

  // Um caractere garantido por classe + o restante do alfabeto completo.
  const chars = classes.map((set) => set[uniformIndex(set.length, next)]);
  while (chars.length < length) chars.push(alphabet[uniformIndex(alphabet.length, next)]);

  // Fisher-Yates para que os caracteres garantidos não fiquem sempre no início.
  for (let i = chars.length - 1; i > 0; i--) {
    const j = uniformIndex(i + 1, next);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}
