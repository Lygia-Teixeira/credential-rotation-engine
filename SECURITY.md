# Política de segurança

## Escopo

Este repositório é uma implementação de referência para portfólio. Ele lida
com senhas em texto claro durante a rotação, então trate qualquer uso real
com o cuidado de uma ferramenta privilegiada.

## Reportando uma vulnerabilidade

Não abra issue pública para vulnerabilidades. Use o recurso
**"Report a vulnerability"** (GitHub Security Advisories) deste repositório.
Inclua passos de reprodução e o impacto esperado. A resposta inicial é feita
em até 7 dias.

## Recomendações para quem for usar

- Nunca versione `.env`, exports do cofre, inventários reais ou o diretório `data/`.
- Exports JSON não criptografados contêm todas as senhas em claro: use só em
  laboratório e apague em seguida.
- Use uma conta de serviço no cofre com acesso mínimo e uma sessão
  `BW_SESSION` de curta duração.
- Sempre cadastre `hostKeySha256` dos alvos; `CRE_INSECURE_SKIP_HOSTKEY=1`
  existe apenas para laboratório.
- Rode o dry-run e leia o plano antes de usar `--execute`.
- Instale dependências com `npm ci` (lockfile) e revise atualizações.
