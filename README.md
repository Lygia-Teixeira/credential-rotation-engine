# credential-rotation-engine

Motor de **compliance e rotação de credenciais** para cofres compatíveis com
Bitwarden/Vaultwarden. Mede a idade de cada senha contra uma política (ex.:
90 dias) e troca as vencidas em lote nos sistemas de destino, por meio de
conectores plugáveis, com **dry-run por padrão** e uma ordem de gravação
pensada para nunca perder a senha que está valendo.

> Versão de referência, escrita para portfólio a partir de um sistema usado
> em produção. Os dados, hosts e nomes são fictícios. O foco aqui é a
> técnica e as decisões de segurança, não cobrir todos os casos de um
> ambiente real.

## O problema

Em equipes de infraestrutura pequenas é comum encontrar:

- senhas em planilhas, documentos compartilhados e conversas de chat;
- credenciais de servidor e de banco que não são trocadas há anos, porque
  trocar à mão é lento e arriscado ("e se eu trocar no servidor e esquecer
  de atualizar no cofre?");
- nenhuma visão de quais senhas estão vencidas segundo a política interna.

Adotar um cofre (Bitwarden/Vaultwarden) resolve o armazenamento, mas o cofre
não sabe nada de política de idade nem troca a senha no sistema de destino.
Este projeto cobre essa lacuna.

## O que ele faz

| Comando | O que faz | Altera algo? |
|---|---|---|
| `cre audit` | Relatório de idade das senhas por política (terminal, JSON ou HTML) | Não |
| `cre rotate` | Monta o plano e roda o **precheck** somente leitura em cada alvo | Não (dry-run) |
| `cre rotate --execute --confirm <hash>` | Executa exatamente o plano revisado | Sim |
| `cre history` | Mostra o histórico de rotações (sem senhas) | Não |

Fontes de dados do cofre:

- **Bitwarden CLI (`bw`)**: modo normal, funciona com Bitwarden e Vaultwarden;
- **export JSON**: para demonstração e laboratório (`--export arquivo.json`).

Conectores implementados: `ssh-linux-user` (chpasswd via SSH) e
`mysql-user` (`ALTER USER` via SSH no host do banco). A interface para outros
(WHM/cPanel, WordPress, API HTTP genérica) está documentada em
[`src/connectors/interface.js`](src/connectors/interface.js).

## Arquitetura

```mermaid
flowchart LR
    subgraph Cofre
        BW[(Bitwarden / Vaultwarden)]
    end
    CLI[bin/cre.js] --> VA[Vault adapter<br/>bw CLI ou export JSON]
    VA <--> BW
    CLI --> AGE[compliance/age<br/>idade x política]
    CLI --> SEL[rotation/selection<br/>o que rotacionar + hash do plano]
    INV[inventário JSON<br/>item → conector + alvo<br/>sem segredos] --> SEL
    SEL --> ENG[rotation/engine<br/>dry-run, confirmação,<br/>stage → apply → commit]
    ENG --> VA
    ENG --> CON{{conectores}}
    CON --> C1[ssh-linux-user]
    CON --> C2[mysql-user]
    CON -.-> C3[whm-account<br/>wordpress-admin<br/>http-api-key]
    C1 & C2 --> POOL[SshPool<br/>1 conexão por host,<br/>host key fixada]
    POOL --> T[(srv-01.example.com<br/>db-01.example.com)]
    ENG --> HIST[(histórico JSONL<br/>sem senhas)]
    AGE --> REP[relatório HTML]
```

Separação de responsabilidades:

- **seleção** é uma função pura (sem rede, sem disco), fácil de testar e auditar;
- **conectores** só sabem trocar uma senha num tipo de sistema; não sabem de
  cofre, lote, histórico ou confirmação;
- **motor** concentra as regras que não podem variar entre conectores: ordem
  de gravação, rollback, concorrência, histórico e redação de segredos.

## Fluxo de rotação segura, passo a passo

1. **Inventário sem segredos.** Cada entrada liga um item do cofre a um
   conector e a um alvo. O login SSH usado para chegar ao alvo é `key`
   (chave privada fora do repositório), `agent` ou `vault` (senha lida de
   outro item do cofre em tempo de execução). Segredo inline no inventário
   é rejeitado na validação.
2. **Seleção.** Para cada entrada, o motor confere: o item existe no cofre e
   é do tipo Login, o conector existe, o alvo passa na validação (allowlist
   de usuário/host), a senha venceu pela política (global ou do item) e não
   foi trocada há menos de `minAgeDays`.
3. **Dry-run (padrão).** Roda o `precheck` somente leitura em cada alvo
   (a conta existe? há privilégio para trocar?) e imprime o **hash do
   plano**, um SHA-256 dos itens, conectores e alvos selecionados.
4. **Confirmação explícita.** A execução real exige `--execute` **e**
   `--confirm <hash>`. Se o cofre ou o inventário mudaram depois do
   dry-run, o hash muda e a execução é recusada: roda exatamente o que foi
   revisado.
5. **Lote com concorrência limitada.** Itens são agrupados por conexão
   (`host:porta:usuário`). Dentro do grupo, em sequência numa única
   conexão SSH; entre grupos, em paralelo até `CRE_CONCURRENCY`. Isso evita
   abrir dezenas de conexões no mesmo host (o que dispara fail2ban/IDS e
   pode bloquear o IP da própria automação).
6. **Por item, cofre primeiro, em duas fases:**

```mermaid
sequenceDiagram
    participant E as Motor
    participant V as Cofre
    participant T as Alvo
    E->>T: precheck (somente leitura)
    E->>E: gera senha (crypto.randomBytes)
    E->>V: STAGE: campo oculto rotation:pending-password = nova
    Note over V: login.password ainda = antiga (ainda vale)
    E->>T: APPLY: troca a senha (segredo via stdin)
    alt falhou de forma conhecida
        E->>V: ROLLBACK: remove o campo pendente
    else resultado desconhecido (timeout)
        Note over V: mantém antiga + nova, marca para reconciliação
    else sucesso
        E->>V: COMMIT: login.password = nova, antiga → passwordHistory
    end
    E->>E: histórico JSONL (sem senha)
```

### Por que esta ordem

A ordem ingênua (trocar no alvo e depois gravar no cofre) tem uma janela
perigosa: se a gravação no cofre falhar depois que o alvo já mudou, a única
cópia da senha que funciona está na memória de um processo prestes a
terminar. Com **stage → apply → commit**:

| Falha em | Estado do alvo | Estado do cofre | Ação |
|---|---|---|---|
| stage | inalterado | inalterado | nada a fazer |
| apply (erro conhecido) | inalterado | campo pendente removido (rollback) | nada a fazer |
| apply (timeout) | desconhecido | antiga em `login.password`, nova no campo pendente | reconciliar: testar qual vale |
| commit | nova | nova no campo pendente | reconciliar: promover o pendente |
| processo morre no meio | qualquer | as duas senhas no item | reconciliar |

Em nenhum caso a senha que vale no alvo deixa de estar no cofre. Uma
execução seguinte **não toca** um item com campo pendente: a pendência
precisa ser resolvida antes.

### Outras salvaguardas

- **Trava de mutação do item:** antes de gravar, o item modificado é
  comparado com o original; se qualquer coisa além de `login.password`,
  `passwordRevisionDate`, `passwordHistory` e do campo pendente mudar, a
  gravação é abortada (URI, usuário, TOTP, notas e campos customizados
  ficam intactos).
- **Segredo nunca em argv:** a senha nova vai por stdin (`chpasswd`, cliente
  `mysql`) e o JSON do item vai por stdin para `bw encode`/`bw edit`.
  Argumentos de processo aparecem em `ps`, em `/proc` e em logs de auditoria.
- **Sem pty:** pty ecoa a entrada (a senha) para a saída do comando.
- **Validação + escape:** usuário Linux e conta MySQL passam por allowlist;
  ainda assim, tudo que vai para o shell remoto passa por `shellQuote` e
  tudo que vai para SQL passa por `sqlStringLiteral`.
- **Host key fixada:** cada alvo declara `hostKeySha256`; sem isso, um MITM
  receberia a senha nova dentro do canal.
- **Gerador:** `crypto.randomBytes` com rejection sampling (sem viés de
  módulo), uma classe de caractere garantida, embaralhamento Fisher-Yates.
  O alfabeto exclui aspas, crase, `$`, barra invertida, `:` e espaço para reduzir quebra em sistemas
  legados (defesa em profundidade; o escape continua sendo aplicado).
- **Histórico allowlist:** só campos conhecidos vão para o JSONL; mensagens
  de erro passam por redação da senha nova antes de serem gravadas.
- **Sessão do cofre fora do processo:** o motor não vê a senha mestra; usa
  `BW_SESSION` de quem desbloqueou o cofre (`bw unlock --raw`).

## Modelo de ameaças (resumo)

| Ameaça | Mitigação | Risco residual |
|---|---|---|
| Perder a senha válida no meio da rotação | stage → apply → commit; reconciliação explícita | Operador ignorar o aviso de reconciliação |
| Execução acidental em produção | dry-run por padrão; `--execute` + hash do plano | Operador confirmar sem ler o plano |
| Injeção de comando/SQL via inventário | allowlist + escape + segredo por stdin | Conector novo que não siga o contrato |
| MITM no SSH | host key SHA-256 fixada por alvo | Fingerprint cadastrado errado na origem |
| Vazamento por `ps`/logs/histórico | stdin, sem pty, histórico allowlist + redação | Logs do próprio alvo (ex.: query log do MySQL ativo) |
| Automação bloqueada por IDS | uma conexão por host, concorrência limitada | Política de IDS muito agressiva |
| Comprometimento da máquina que executa | conta de serviço no cofre só com as coleções rotacionáveis; sessão efêmera | Quem controla a máquina durante a execução vê as senhas em memória |
| XSS no relatório | `escapeHtml` + CSP `default-src 'none'` | — |

Fora de escopo: segurança do próprio servidor do cofre, rotação da conta de
serviço do cofre, credenciais de aplicações que leem a senha de arquivo de
configuração (trocar a senha do banco sem atualizar a aplicação derruba a
aplicação — veja Limitações).

## Como rodar em modo demonstração

Requer Node.js 20.10+. O modo `--demo` usa os dados fictícios de
[`examples/`](examples/), conectores **simulados** (não abrem conexão
nenhuma) e uma data fixa (2026-10-01) para o resultado ser reproduzível.

```bash
npm ci
npm test

# 1) relatório de idade (terminal + HTML em out/)
npm run demo:audit

# 2) plano de rotação: dry-run, nada é alterado
npm run demo:rotate
#   Plano: 5 item(ns) para rotacionar, 4 ignorado(s). Hash do plano: 17dff5deae45

# 3) execução "real" sobre o cofre em memória, com falhas simuladas
node bin/cre.js rotate --demo --execute --confirm 17dff5deae45
#   rotated                    srv-01 / deploy (Linux)
#   rotated                    db-01 / app_orders (MySQL)
#   apply-failed-rolled-back   srv-02 / backup (Linux)
#   precheck-failed            srv-03 / ops (Linux)
#   apply-outcome-unknown      db-02 / legacy_crm (MySQL)

node bin/cre.js history --demo
```

O inventário de exemplo também mostra entradas recusadas na seleção: conector
inexistente, item ausente do cofre e um nome de usuário com tentativa de
injeção (`automation; rm -rf /`).

### Uso real (resumo)

```bash
cp .env.example .env               # ajuste a política e o caminho da chave SSH
export BW_SESSION="$(bw unlock --raw)"
node --env-file=.env bin/cre.js audit --html out/compliance.html
node --env-file=.env bin/cre.js rotate --inventory inventario.json
node --env-file=.env bin/cre.js rotate --inventory inventario.json --execute --confirm <hash>
```

Recomendações: uma conta de serviço no cofre com acesso só às coleções
rotacionáveis; no alvo, um usuário dedicado (`rotator`) com sudo restrito a
`chpasswd` e `mysql`; arquivo de opções do MySQL (`adminDefaultsFile`) com
`chmod 600`.

## Estrutura

```
bin/cre.js                     CLI
src/compliance/age.js          idade da senha x política
src/rotation/selection.js      o que rotacionar + hash do plano
src/rotation/engine.js         dry-run, confirmação, stage/apply/commit, rollback
src/rotation/concurrency.js    agrupamento por conexão + limite de concorrência
src/rotation/history.js        histórico JSONL sem segredos
src/vault/                     adaptadores (bw CLI, export JSON) + trava de mutação
src/connectors/                contrato, ssh-linux-user, mysql-user, pool SSH
src/security/                  gerador de senha, escape de shell/SQL/HTML
src/report/html.js             relatório HTML estático
test/                          node:test (sem dependências)
examples/                      export e inventário fictícios
```

## Limitações

- **Não atualiza consumidores da senha.** Trocar a senha de uma conta MySQL
  usada por uma aplicação sem atualizar o arquivo de configuração dela
  derruba a aplicação. Conectores para esse caso precisam trocar nos dois
  lugares de forma coordenada (a versão original tinha um conector
  específico para isso).
- **Reconciliação é manual.** O motor detecta e sinaliza itens pendentes,
  mas não decide sozinho qual senha vale.
- **Sem verificação pós-troca.** O contrato admite um `verify()` (ex.: logar
  com a senha nova), não implementado nesta versão.
- **Idade = data da troca no cofre**, não a data da troca no alvo. Se alguém
  trocar a senha direto no servidor sem atualizar o cofre, o relatório não
  sabe.
- **Escala do `bw` CLI:** cada leitura/escrita é um processo; para milhares
  de itens, uma integração pela API do cofre seria mais eficiente.
- **Strings em JS são imutáveis:** não há como zerar a senha da memória do
  processo; a mitigação é o processo ser de vida curta.
- Painel web, PDF e envio de relatório por e-mail da versão original não
  foram reproduzidos aqui.

## Contexto

Versão de referência inspirada em problemas reais de um ambiente de produção que administro, reescrita do zero sem código, dados ou infraestrutura de clientes. Desenvolvida com assistência de IA. Arquitetura, decisões de segurança, testes e validação são de minha autoria.

## Licença

[MIT](LICENSE) © 2026 Lygia Teixeira
