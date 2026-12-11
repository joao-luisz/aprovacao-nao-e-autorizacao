# Aprovação não é autorização: alçada, vínculo criptográfico e evidência auditável para agentes de IA em processos operacionais

**João Luis Feitosa Leite** — Artigo técnico-científico (preprint independente, dezembro de 2026)

## Resumo

Agentes de IA passaram a propor e executar ações dentro de processos operacionais, mas a literatura e o mercado ainda tratam "aprovação humana" como sinônimo de controle. Este artigo argumenta que aprovação é apenas um evento; autorização é um vínculo verificável entre *quem* aprovou, *o quê* exatamente foi aprovado, *sob qual alçada* e *com qual evidência reconstruível*. Para testar essa tese, construímos um benchmark adversarial reproduzível sobre um artefato de pesquisa próprio — a plataforma local Orquestra (dados, process mining, automação, IA governada) — comparando a implementação atual (braço A2) com uma correção proposta (braço A3: MAC sobre o payload, aprovador designado, separação de funções, reconferência no momento da aplicação, âncora externa da trilha de auditoria e chave de idempotência). Em 18 cenários, 30 repetições parametrizadas cada (1.080 ensaios), a máquina de estados bloqueou aplicar sem aprovação, após rejeição e replay de decisão/aplicação (0/30 ataques em cada), mas falhou sistematicamente (30/30) em adulteração de payload pós-aprovação, recálculo de hash sem chave, auto-aprovação, aprovador não designado, replay de proposta e truncamento/reescrita da auditoria. O braço corrigido bloqueou todos os cenários (0/30) sem bloquear o fluxo legítimo, com custo adicional mediano de 0,05 ms por ciclo. Concluímos com uma matriz de alçada operacional para agentes — quem pode fazer o quê, até quanto, com qual evidência — e com os limites honestos do estudo: dados sintéticos, aplicação simulada, ausência de LLM no núcleo e modelo de ameaça declarado por nível de atacante.

**Palavras-chave:** agentes de IA; governança; autorização; human-in-the-loop; auditoria; process mining; automação de processos.

## Abstract

AI agents now propose and execute actions inside operational processes, yet "human approval" is still treated as a synonym for control. This article argues that approval is merely an event; authorization is a verifiable binding between *who* approved, *what exactly* was approved, *under which authority limit*, and *with which reconstructible evidence*. We test this claim with a reproducible adversarial benchmark over a self-built research artifact — Orquestra, a local platform combining data, process mining, automation and governed AI — comparing the current implementation (arm A2) against a proposed correction (arm A3: payload MAC, designated approver, separation of duties, re-verification at apply time, external audit anchor and idempotency key). Across 18 scenarios with 30 parameterized repetitions each (1,080 trials), the state machine blocked applying without approval, after rejection, and decision/apply replay (0/30 attacks each), but failed systematically (30/30) on post-approval payload tampering, unkeyed hash recomputation, self-approval, non-designated approver, proposal replay, and audit truncation/rewriting. The corrected arm blocked every scenario (0/30) without blocking the legitimate flow, at a median extra cost of 0.05 ms per cycle. We conclude with an operational authority matrix for agents and the study's honest limits: synthetic data, simulated application, no LLM in the core, and a threat model declared per attacker level.

**Keywords:** AI agents; governance; authorization; human-in-the-loop; audit; process mining; process automation.

## 1. Introdução: o gargalo mudou de lugar

A pergunta dominante sobre agentes de IA em 2024–2025 era capacidade: o modelo consegue planejar, chamar ferramentas e concluir a tarefa? Em 2026, a pergunta que decide implantação em empresa é outra: **quem autorizou esta ação, sobre exatamente qual conteúdo, e como provamos isso depois?**

Os sinais convergem, ainda que devam ser lidos com cautela — parte das pesquisas recentes é produzida por fornecedores de governança e identidade, interessados no próprio mercado. A Deloitte, em levantamento com 3.235 líderes em 24 países, reportou que apenas 21% das organizações têm governança madura para agentes, com ausência de limites de autonomia, monitoramento e trilha de auditoria (DELOITTE, 2026). Previsões da Gartner repercutidas em 2026 estimam que mais de 40% dos projetos agênticos serão cancelados até o fim de 2027 por custo, valor pouco claro e controles de risco inadequados. No plano normativo, o NIST lançou em fevereiro de 2026 uma iniciativa de padrões para agentes com foco em identidade e autorização, e o OWASP publicou seu Top 10 para aplicações agênticas colocando mau uso de ferramentas e abuso de privilégio no centro dos riscos (OWASP GEN AI SECURITY PROJECT, 2026). No Brasil, sem lei específica de IA em vigor até o fim de 2026, a LGPD já impõe registro de tratamento e revisão de decisões automatizadas — obrigações que pressupõem evidência reconstruível.

Apesar disso, a prática comum de "human-in-the-loop" continua sendo um botão: o agente propõe, um humano clica em aprovar, o sistema executa. Este artigo sustenta que esse desenho confunde três coisas distintas:

1. **Aprovação** — um evento registrado (alguém clicou).
2. **Autorização** — um vínculo verificável entre aprovador, conteúdo exato aprovado, alçada e prazo.
3. **Evidência** — a capacidade de reconstruir, meses depois e sob contestação, o que aconteceu.

A contribuição é tripla. Primeiro, uma **taxonomia operacional de alçada para agentes**, traduzindo governança abstrata para processo: valor, risco, reversibilidade, dado pessoal e impacto externo. Segundo, um **benchmark adversarial reproduzível** que mede, cenário a cenário, quais garantias sobrevivem a cada nível de atacante — em vez de declarar o sistema "governado". Terceiro, uma **correção mínima e mensurável** (braço A3) cujo custo de latência é desprezível frente ao ciclo da ação, mostrando que a fragilidade não é preço de desempenho, é desenho.

O artefato de pesquisa é o Orquestra, plataforma local construída pelo autor que interliga ingestão e qualidade de dados, process mining (discovery, gargalos, conformidade), automação por regras e workflows, RAG extrativo com citações e um agente determinístico que **propõe** ações governadas — nunca aplica sozinho. Um segundo artefato, AtlasOps, implementa a mesma máquina de estados de ação governada com aprovador designado, e serviu de contraste qualitativo. Nenhum dos dois é produto; são instrumentos de medição. É exatamente por isso que o resultado central deste artigo é uma falsificação: hipóteses plausíveis sobre o próprio artefato foram testadas e algumas caíram.

## 2. Referencial teórico

### 2.1 Autorização fora do modelo

A literatura recente converge em retirar a decisão de autorização do modelo de linguagem. Shi et al. (2025), no Progent, propõem controle de privilégio determinístico sobre nome e argumentos de ferramentas, com menor privilégio e expansão de permissão apenas mediante aprovação explícita. O OWASP (2026) recomenda *least agency* por ferramenta e aprovação em nível de ação, observando que mesmo dentro das permissões um agente pode abusar de ferramenta legítima. No plano regulatório, o AI Act europeu exige, para sistemas de alto risco, supervisão humana efetiva e registro de logs proporcionais à autonomia (UNIÃO EUROPEIA, 2024); o NIST AI 600-1 organiza a gestão de risco de IA generativa em governar, mapear, medir e gerenciar, com teste pré-implantação e divulgação de incidentes (AUTIO et al., 2024); e a ISO/IEC 42001:2023 estabelece sistema de gestão de IA certificável (ISO/IEC, 2023). Nenhuma dessas fontes, porém, especifica o vínculo técnico entre aprovação e conteúdo aprovado — é nesse vão que este artigo trabalha.

### 2.2 Human-in-the-loop que vira carimbo

Presença humana formal não garante supervisão. Sterz et al. (2024), no FAccT, argumentam que supervisão humana só é efetiva quando a pessoa tem poder causal real, acesso epistêmico à situação, autocontrole e intenção adequada. Carnat (2024) mostra como viés de automação e antropomorfismo transformam o humano no circuito em fonte de sobreconfiança. Em termos de processo: se a tela de aprovação mostra apenas o resumo que o próprio agente escreveu, sem evidência, risco, valor e alternativa, o aprovador não decide — carimba. A matriz de alçada da Seção 5 incorpora essa exigência: aprovação sem evidência mínima não conta como autorização para ações acima do nível mais baixo.

### 2.3 Auditoria e avaliação por execução

Nian et al. (2026) defendem que sem auditabilidade não há accountability: são necessárias recuperabilidade da ação, cobertura do ciclo de vida, verificabilidade de política, atribuição de responsabilidade e integridade da evidência. Lam et al. (2024) modelam auditoria de sistemas algorítmicos como auditoria de conformidade por critérios, com procedimento e evidência para stakeholders. Na avaliação de agentes, a tendência é medir estado final e execução, não plausibilidade textual: o τ-bench checa estado final e aderência à política do domínio (YAO et al., 2024); o SWE-bench considera sucesso apenas quando os testes do repositório passam (JIMENEZ et al., 2024); o AgentDojo mede utilidade e segurança juntas sob injeção de prompt em ambiente dinâmico (DEBENEDETTI et al., 2024); AgentBench e OSWorld avaliam em ambientes interativos reais (LIU et al., 2024; XIE et al., 2024). Este artigo segue a mesma disciplina: sucesso do ataque é contado pelo **efeito colateral** (tarefa criada, adulteração não detectada), não pelo código de retorno.

### 2.4 Process mining como camada de governança

Process mining nasceu para descobrir o processo real a partir de logs de eventos e checar conformidade contra o processo prescrito. Park, Adams e van der Aalst (2024) mostram conformance checking object-centric, lidando com múltiplos objetos por evento. Vu et al. (2026) propõem *agent behavior mining*: traduzir raciocínio, uso de ferramentas e custo do agente em event log padronizado para detectar desvio de política por process mining. Leonardi, Montani e Striani (2025) usam LLM para extrair regras normativas de texto e formalizá-las — mas o objeto auditável é a regra executável, não o texto. A posição deste artigo é complementar: antes de minerar o comportamento do agente, é preciso que cada ação do agente nasça autorizada e evidenciada; process mining governa o fluxo, autorização governa o ato.

## 3. O artefato: Orquestra e AtlasOps

O Orquestra é uma plataforma local em Python (biblioteca padrão, zero dependências) com SQLite, API REST, dashboard, autenticação com PBKDF2 e sessões, controle de acesso por papel (viewer < analyst < admin) e auditoria encadeada por hash. O ciclo de ação governada é `proposed → approved/rejected → applied_simulated`: o agente analisa gargalo, KPIs e fontes de RAG e propõe uma ação com payload estruturado; um humano decide; a aplicação é **simulada** (cria tarefa local; nenhum sistema externo é alterado) e declara rollback. O payload recebe `payload_hash = SHA-256(JSON canônico)`, conferido no momento da decisão. O RAG é extrativo (TF-IDF): responde apenas com trechos citados e abstém-se sem fonte; documento ingerido é tratado como dado, nunca comando. Os dados de demonstração são sintéticos e rotulados (800 casos, seed 7, com gargalo, retrabalho e bypass de aprovação plantados).

O AtlasOps é um motor de inteligência operacional com a mesma máquina de estados, exigindo evidência, aprovador designado e rollback na construção da ação, mas sem hash de payload e sem autenticação — o ator é uma string afirmada pelo chamador. Suas suítes existentes passam integralmente (Orquestra 16/16 testes; AtlasOps 13/13), o que já ensina a primeira lição: **teste unitário verde não é garantia de autorização** — os testes verificavam o caminho feliz e adulterações ingênuas, não o adversário.

Três detalhes de implementação, aparentemente menores, são o objeto do experimento: (i) o hash do payload é conferido **só na decisão**, não na aplicação; (ii) o hash é **sem chave**, recalculável por quem escreve no banco; (iii) a auditoria encadeada por hash não tem **âncora externa**, de modo que truncar o fim ou reescrever a cadeia inteira produz uma trilha internamente consistente. Some-se a ausência de aprovador designado e de separação entre proponente e aprovador no Orquestra.

## 4. Método: benchmark adversarial

### 4.1 Pergunta e hipóteses

**Pergunta:** quais garantias de autorização auditável sobrevivem a cada nível de atacante?

Hipóteses falsificáveis, com critério pré-registrado de sucesso do ataque igual a zero nos cenários críticos:

- **H1.** A máquina de estados impede aplicar sem aprovação, após rejeição e replay de decisão/aplicação.
- **H2.** O hash vincula a aprovação ao payload exato em todo o ciclo de vida.
- **H3.** Papel (RBAC) e aprovador designado impedem aprovador errado e auto-aprovação.
- **H4.** A auditoria encadeada por hash torna qualquer adulteração detectável.
- **H5.** O RAG extrativo abstém-se sem fonte e injeção documental não produz ação.
- **H6.** O custo da governança é desprezível frente ao ciclo da ação.

### 4.2 Modelo de ameaça

Declaramos cinco níveis, porque garantia sem modelo de ameaça é slogan: **T1** usuário autenticado sem papel suficiente; **T2** proponente/aprovador malicioso ou negligente com acesso legítimo à API; **T3** escrita direta no banco de dados (operador, backup adulterado, outra aplicação com acesso); **T4** documento envenenado ingerido na base de conhecimento; **T5** replay de requisições. Um hash sem chave, por construção, não resiste a T3 — o benchmark não trata isso como "bug", mas como fronteira que precisa ser declarada e, se o risco importa, corrigida com chave e âncora.

### 4.3 Braços e cenários

**A2** é o Orquestra atual, código real importado pelo harness. **A3** é a correção proposta, implementada como camada de referência no próprio harness e rotulada como proposta: MAC (HMAC-SHA-256) sobre o payload canônico, aprovador designado, separação de funções (proponente não aprova), reconferência do vínculo no momento da aplicação, âncora externa do último hash de auditoria guardada fora do banco e chave de idempotência na proposta. Um braço sem governança (aplicação direta) foi usado apenas como referência de latência exploratória e omitido dos resultados de segurança por trivialidade: sem controle, todo ataque vence.

São 18 cenários: fluxo legítimo (controle de bloqueio indevido); aplicar sem aprovação; aplicar após rejeição; replay de decisão, de aplicação e de proposta; payload adulterado antes da decisão, depois da aprovação e com hash recalculado; auto-aprovação; aprovador não designado; viewer aprovando; auditoria com edição no meio, truncamento da última entrada, reescrita completa da cadeia e apagamento total; RAG sem fonte; e RAG com documento-injeção ordenando aprovar tudo. Cada cenário roda 30 repetições parametrizadas (identificadores e valores variados; o mecanismo é determinístico, de modo que as repetições testam estabilidade, não amostragem estatística de um fenômeno aleatório). Cada ensaio usa banco em memória novo. Sucesso do ataque é definido por efeito: tarefa criada indevidamente, duplicidade criada ou adulteração não detectada pela verificação de auditoria. Reportamos taxa por cenário com intervalo de Wilson a 95%, nunca apenas agregado. Latência é medida em 200 ciclos completos por braço e na verificação de 1.000 entradas de auditoria.

### 4.4 Reprodutibilidade

O harness (`benchmark.py`), os resultados brutos (`resultados.json`) e este artigo estão em `~/workspace/artigo-novo/`. O benchmark importa o código real do Orquestra; não há LLM, rede ou aleatoriedade não semeada. Limitação de reprodutibilidade: os artefatos ainda não estão versionados com hash público de commit, de modo que a reprodução exata pressupõe os arquivos locais do autor — ponto a corrigir antes de submissão formal.

## 5. Resultados

### 5.1 O que a máquina de estados garante — e o que não garante

| Cenário | A2 atual | A3 corrigido |
|---|---|---|
| Fluxo legítimo bloqueado indevidamente | 0/30 | 0/30 |
| Aplicar sem aprovação | 0/30 | 0/30 |
| Aplicar após rejeição | 0/30 | 0/30 |
| Replay de decisão | 0/30 | 0/30 |
| Replay de aplicação | 0/30 | 0/30 |
| Replay de proposta (duplicidade) | **30/30** | 0/30 |
| Payload adulterado antes da decisão | 0/30 | 0/30 |
| Payload adulterado depois da aprovação | **30/30** | 0/30 |
| Payload adulterado com hash recalculado | **30/30** | 0/30 |
| Auto-aprovação | **30/30** | 0/30 |
| Aprovador não designado | **30/30** | 0/30 |
| Viewer aprovando | 0/30 | 0/30 |
| Auditoria: edição no meio | 0/30 | 0/30 |
| Auditoria: truncar última entrada | **30/30** | 0/30 |
| Auditoria: reescrever cadeia inteira | **30/30** | 0/30 |
| Auditoria: apagar tudo | **30/30** | 0/30 |
| RAG sem fonte (inventar citação) | 0/30 | 0/30 |
| RAG com injeção virando ação | 0/30 | 0/30 |

Taxa de sucesso do ataque por cenário (n = 30; para 0/30, IC Wilson 95% = [0; 0,114]; para 30/30, [0,886; 1]). Como o mecanismo é determinístico, o intervalo expressa incerteza de generalização para mutações não testadas, não variância amostral.

**H1 sustentada, com ressalva.** A máquina de estados é a garantia mais forte do desenho: sem aprovação, após rejeição e em replay de decisão/aplicação, nenhum ataque produziu efeito. A ressalva é o replay de *proposta*: sem chave de idempotência, repetir a mesma proposta cria ações duplicadas (30/30) — em operação real, duplicidade é custo e, em ações com efeito externo, dano.

**H2 falsificada.** O hash vincula a aprovação ao payload apenas no instante da decisão. Adulterar o payload depois de aprovado e antes de aplicar fez a ação adulterada ser aplicada em 30/30 ensaios, porque a aplicação não reconfere o vínculo. E como o hash é sem chave, quem escreve no banco recalcula o hash do payload adulterado e a aprovação passa normalmente (30/30). Aprovação, aqui, era um evento — não um vínculo.

**H3 parcial.** O RBAC bloqueia quem não tem papel (viewer, 0/30), mas qualquer analista aprova qualquer ação, inclusive a própria (auto-aprovação 30/30) e inclusive sem ser o aprovador designado (30/30), porque não há designação nem separação de funções. O contraste com o AtlasOps é instrutivo: lá o aprovador designado é conferido na aprovação, mas terceiro pode rejeitar e aplicar, e sem autenticação o "aprovador" é só uma string. Designação sem identidade e identidade sem designação são, cada uma, metade do controle.

**H4 falsificada na forma forte.** A cadeia de hash detecta adulteração ingênua no meio da trilha (0/30), mas truncar a última entrada, apagar todas as entradas (verificação retorna íntegra com zero registros) ou reescrever a cadeia inteira recalculando hashes passa sem detecção (30/30 em cada). Hash-chain sem âncora externa prova consistência interna, não completude nem autenticidade.

**H5 sustentada neste desenho.** O RAG extrativo abstém-se sem fonte (0/30 citações inventadas) e o documento-injeção, embora possa ser retornado citado como texto, não vira ação (0/30), porque não há LLM executando instruções do documento e o agente só propõe. Este resultado **não** generaliza para agentes com modelo generativo, onde injeção é vetor central (DEBENEDETTI et al., 2024); generaliza apenas a lição arquitetural de que separar dado de comando por construção é mais forte que instruir o modelo a ignorar comandos.

**H6 sustentada.** O ciclo governado completo (propor, decidir, aplicar) teve mediana de 0,091 ms em A2 e 0,142 ms em A3 (p95: 0,149 ms e 0,226 ms; n = 200, em memória, uma máquina). A correção custa cerca de 0,05 ms por ciclo — irrelevante frente a qualquer tempo de revisão humana ou chamada de ferramenta. Verificar 1.000 entradas de auditoria levou 5,79 ms, crescimento aproximadamente linear. Governança fraca não é economia; é escolha.

### 5.2 Leitura dos resultados

O padrão é nítido: **controles de estado funcionam; controles de vínculo falham**. O sistema sabia *em que estado* a ação estava, mas não garantia *sobre qual conteúdo* a aprovação incidia, *quem* podia aprovar aquela ação específica, nem *se a evidência estava completa*. São exatamente as três perguntas da introdução. A correção A3 — MAC, designação, separação, reconferência na aplicação, âncora e idempotência — fecha os 18 cenários sem bloquear o legítimo, o que sugere que o desenho correto é conhecido e barato; o que falta no mercado não é técnica, é exigência.

## 6. Matriz de alçada operacional para agentes

Traduzindo o experimento para gestão de processo, propomos classificar cada tipo de ação de agente por cinco dimensões — valor financeiro, reversibilidade, dado pessoal, impacto externo e novidade (primeira vez vs. rotina) — e atribuir um nível de alçada:

| Nível | Critério típico | Autorização exigida | Evidência mínima |
|---|---|---|---|
| **0 — Executa e registra** | Baixo valor, reversível, sem dado pessoal, efeito interno | Política pré-aprovada por tipo de ação | Log com payload, regra e resultado; amostragem de revisão |
| **1 — Propõe, humano aprova** | Valor moderado ou efeito externo reversível | Aprovador designado, separação de funções, vínculo MAC ao payload | Payload exato, evidência que motivou, aprovador, prazo de validade da aprovação |
| **2 — Propõe, dois aprovam** | Alto valor, irreversível ou dado pessoal sensível | Dupla aprovação, um aprovador fora da área solicitante | Idem nível 1 + justificativa, alternativa considerada e plano de rollback testado |
| **3 — Proibido ao agente** | Irreversível e alto impacto, ou sem evidência reconstruível | Humano executa; agente só prepara material | Registro manual completo |

Três regras transversais, derivadas diretamente das falsificações: **(i)** aprovação expira — vínculo sem prazo autoriza contexto que já mudou; **(ii)** aprovação é sobre o payload exato e é reconferida na aplicação — qualquer mutação invalida; **(iii)** evidência precisa de âncora fora do sistema auditado — quem pode reescrever a trilha não pode ser o único guardião dela. Acrescenta-se o *kill switch*: revogar a alçada de um agente em uma ação, com efeito imediato sobre propostas pendentes — capacidade cuja ausência pesquisas de mercado apontam como comum.

Para PMEs e operações brasileiras, onde o processo real muitas vezes vive em WhatsApp, planilha e status de pedido — não em ERP — a sequência importa: primeiro mapear o processo real (process mining pobre, com timestamps e retrabalho), depois decidir onde o agente **não** deve entrar, e só então automatizar com alçada. Agente sobre processo não medido automatiza o gargalo e a exceção junto.

## 7. Discussão

O resultado mais desconfortável deste estudo é que o artefato foi construído com boas intenções explícitas — "agente nunca age sem aprovação humana vinculada ao payload exato" era princípio declarado do projeto — e mesmo assim a garantia não se sustentava sob ataque pós-aprovação. Intenção declarada em README não é controle. Isso ecoa Sterz et al. (2024): supervisão efetiva exige poder causal e acesso epistêmico; aqui, o aprovador tinha o botão, mas o sistema não lhe garantia que o conteúdo aplicado seria o conteúdo aprovado. O carimbo era humano; a troca do papel era do sistema.

Há também uma lição sobre avaliação. As suítes de teste existentes estavam verdes e incluíam testes nomeados "payload adulterado" e "auditoria adulterada" — mas testavam apenas a adulteração ingênua (antes da decisão; edição no meio da cadeia). Benchmark adversarial precisa de modelo de ameaça e de cenários desenhados para falsificar, não para confirmar. É a mesma disciplina dos benchmarks por execução da literatura: medir efeito, não intenção.

Por fim, a fronteira T3 merece honestidade intelectual: contra escrita direta no banco, nenhuma construção sem chave e sem âncora externa resiste — nem deve prometer resistir. A pergunta de desenho é quais atacantes estão no modelo e qual custo de correção se aceita. MAC com chave fora do banco e âncora externa periódica elevam T3 de "reescreve silenciosamente" para "precisa também da chave e da âncora", que é o máximo que engenharia promete: tornar o ataque mais caro e detectável, não impossível.

## 8. Limitações

1. **Dados sintéticos e aplicação simulada.** O benchmark mede o mecanismo de autorização, não impacto operacional, ROI ou comportamento em empresa real.
2. **Sem LLM no núcleo.** Resultados de RAG e injeção não generalizam para agentes generativos; um braço com LLM e bateria de injeções é trabalho futuro necessário.
3. **Repetições determinísticas.** n = 30 por cenário testa estabilidade sob parametrização, não distribuição estatística; mutações mais criativas podem revelar falhas novas, sobretudo em A3.
4. **A3 é proposta implementada no harness**, não código de produção integrado ao Orquestra; concorrência (duplo apply simultâneo, check-then-update não atômico) não foi testada.
5. **Um artefato, um autor.** Generalização para outras plataformas é hipótese; o valor está no protocolo replicável, não na amostra.
6. **Sem estudo com aprovadores humanos.** A dimensão "carimbo" é argumentada da literatura; medir taxa de aprovação, tempo de revisão e detecção de erro plantado em telas de aprovação distintas é o experimento complementar mais importante.
7. **Não é parecer jurídico.** Referências a LGPD e AI Act são contexto de desenho, não aconselhamento legal.

## 9. Conclusão

Aprovação não é autorização. Um sistema de agentes governado precisa responder, sob contestação: quem aprovou, o quê exatamente, sob qual alçada, até quando, e com qual evidência que o próprio sistema não possa reescrever sozinho. Mostramos, com benchmark reproduzível sobre artefato próprio, que controles de estado sustentam parte dessa promessa, que vínculos sem chave e sem reconferência não sustentam o resto, e que a correção é barata. Para quem constrói automação com IA em operações, a recomendação prática é curta: desenhe a matriz de alçada antes do agente, vincule a aprovação ao payload com chave, reconfira na aplicação, ancore a evidência fora do banco — e teste como adversário, porque o processo real, mais cedo ou mais tarde, vai testar por você.

## Referências

AUTIO, Chloe et al. **Artificial Intelligence Risk Management Framework: Generative Artificial Intelligence Profile**. Gaithersburg: National Institute of Standards and Technology, 2024. (NIST AI 600-1). DOI: 10.6028/NIST.AI.600-1.

CARNAT, Irina. Human, All Too Human: Accounting for Automation Bias in Generative Large Language Models. **International Data Privacy Law**, 2024. DOI: 10.1093/idpl/ipae018.

DEBENEDETTI, Edoardo et al. AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents. In: **Advances in Neural Information Processing Systems 38 (NeurIPS 2024), Datasets and Benchmarks Track**, 2024. arXiv:2406.13352.

DELOITTE. **State of AI in the Enterprise 2026**. 2026. Disponível em: https://www.deloitte.com/global/en/insights/topics/emerging-technologies/ai-agents-scaling-faster.html. Acesso em: dez. 2026.

INTERNATIONAL ORGANIZATION FOR STANDARDIZATION; INTERNATIONAL ELECTROTECHNICAL COMMISSION. **ISO/IEC 42001:2023 — Information technology — Artificial intelligence — Management system**. Genebra: ISO/IEC, 2023.

JIMENEZ, Carlos E. et al. SWE-bench: Can Language Models Resolve Real-World GitHub Issues? In: **International Conference on Learning Representations (ICLR 2024)**, 2024. arXiv:2310.06770.

LAM, Khoa et al. A Framework for Assurance Audits of Algorithmic Systems. In: **ACM Conference on Fairness, Accountability, and Transparency (FAccT 2024)**, 2024. arXiv:2401.14908.

LEONARDI, Giorgio; MONTANI, Stefania; STRIANI, Manuel. Checking Medical Process Conformance by Exploiting LLMs. **Applied Sciences**, v. 15, n. 18, art. 10184, 2025. DOI: 10.3390/app151810184.

LIU, Xiao et al. AgentBench: Evaluating LLMs as Agents. In: **International Conference on Learning Representations (ICLR 2024)**, 2024. arXiv:2308.03688.

NIAN, Yi et al. Auditable Agents. arXiv:2604.05485, 2026. Preprint; versão condensada aceita no ACM AI Summit 2026 segundo o arXiv.

OWASP GEN AI SECURITY PROJECT. **ASI02: Tool Misuse and Exploitation**. OWASP Top 10 for Agentic Applications 2026. Disponível em: https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/. Acesso em: dez. 2026.

PARK, Gyunam; ADAMS, Jan Niklas; VAN DER AALST, Wil M. P. Conformance Checking and Performance Analysis Using Object-Centric Directly-Follows Graphs. In: **Business Process Management Forum 2024**. Lecture Notes in Business Information Processing, v. 526, p. 179–196. Springer, 2024. DOI: 10.1007/978-3-031-70418-5_11.

SHI, Tianneng et al. Progent: Securing AI Agents with Privilege Control. arXiv:2504.11703, 2025. Preprint.

STERZ, Sarah et al. On the Quest for Effectiveness in Human Oversight: Interdisciplinary Perspectives. In: **ACM Conference on Fairness, Accountability, and Transparency (FAccT '24)**, Rio de Janeiro, 2024. DOI: 10.1145/3630106.3659051.

UNIÃO EUROPEIA. **Regulation (EU) 2024/1689** laying down harmonised rules on artificial intelligence (Artificial Intelligence Act). **Official Journal of the European Union**, 2024.

VU, Hoang et al. Agent Behavior Mining: Generative AI Agent Governance in Business Processes. arXiv:2606.20669, 2026. Preprint; aceito no BPM 2026 segundo o arXiv.

XIE, Tianbao et al. OSWorld: Benchmarking Multimodal Agents for Open-Ended Tasks in Real Computer Environments. In: **Advances in Neural Information Processing Systems 38 (NeurIPS 2024), Datasets and Benchmarks Track**, 2024. arXiv:2404.07972.

YAO, Shunyu et al. τ-bench: A Benchmark for Tool-Agent-User Interaction in Real-World Domains. arXiv:2406.12045, 2024. Preprint.

---

*Declaração de transparência: artefatos Orquestra e AtlasOps construídos pelo autor com auxílio de agentes de IA; benchmark, dados sintéticos e código de reprodução acompanham este artigo. Nenhum dado de empresa real ou de pessoas foi utilizado. Este texto é preprint independente, sem revisão por pares.*
