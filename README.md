# 🛰️ Quantum Radar v2.0 — Auditoria Estatística de Prontidão Pós-Quântica (PQC) e Superfície TLS

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![TLS Security](https://img.shields.io/badge/TLS-1.2%20%7C%201.3%20%7C%20PQC-00E5FF?style=for-the-badge)
![NIST PQC](https://img.shields.io/badge/NIST-FIPS%20203%20%7C%20204%20%7C%20205-6C63FF?style=for-the-badge)
![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit%20%2B%20Plotly-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)
![Pytest](https://img.shields.io/badge/Tests-Pytest-0A9EDC?style=for-the-badge&logo=pytest&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)

> **Ferramenta open-source de auditoria criptográfica, telemetria de handshakes TLS e análise estatística de exposição a ameaças quânticas (*Post-Quantum Cryptography Readiness*) em domínios reais da Internet.**

---

## 💡 Explicação Simples (Sem Termos Complicados)

Se você nunca trabalhou com criptografia ou cibersegurança, este resumo explica **exatamente o que o Quantum Radar faz, o que ele mede e como interpretar os resultados na tela**.

### 1. O que este projeto faz na prática?
Sempre que você entra em um site com o **cadeado do navegador (`https://`)** — como o seu banco, o Google ou o `gov.br` — o seu computador e o servidor do site fazem um **"aperto de mão digital"** (chamado de *handshake*) em frações de segundo. Nesse momento, eles combinam como vão embaralhar os dados para ninguém conseguir espionar sua senha ou suas mensagens no caminho.

O **Quantum Radar** funciona como um **inspetor automático de cadeados da Internet**:
- Ele bate na porta de vários sites reais ao mesmo tempo (por exemplo, 25 sites de bancos, governo, universidades e gigantes de tecnologia);
- Observa **qual tipo de cadeado digital** cada site oferece hoje — sem invadir, sem atacar e sem quebrar nada (exatamente como um navegador comum faria);
- Dá uma **nota de risco de 0 a 100** para cada site e mostra tudo em gráficos fáceis de entender.

### 2. Qual é o problema que estamos investigando?
Os cadeados digitais que protegem quase toda a Internet hoje (**RSA** e **ECDSA**) são muito seguros contra computadores comuns — levaria bilhões de anos para quebrá-los.

Porém, os futuros **computadores quânticos** conseguem resolver a matemática por trás desses cadeados antigos muito mais rápido. E existe um perigo que já acontece **hoje**, chamado **"Colha Agora, Decifre Depois"** (*Harvest Now, Decrypt Later*):
> Imagine um espião que **copia hoje um cofre trancado** com segredos bancários ou de Estado e guarda esse cofre num galpão. Ele não consegue abrir hoje, mas assim que existir uma "chave mestra quântica" no futuro, ele abre tudo o que gravou no passado.

Por isso, o instituto de padrões dos EUA (**NIST**) criou **novos cadeados à prova de computadores quânticos** (chamados de **Criptografia Pós-Quântica / PQC**, como `ML-KEM` e `ML-DSA`). Alguns sites modernos (como **Cloudflare** e **Google**) já começaram a ligar essa proteção nova; muitos bancos e sites públicos ainda não. **O Quantum Radar mede exatamente quem já se protegeu e quem ainda está exposto.**

### 3. O que estamos analisando em cada site?
Para cada endereço da lista, o programa coleta 5 informações principais:

| O que aparece no painel | O que significa na prática (linguagem simples) |
| :--- | :--- |
| **Versão TLS** (`TLSv1.3` ou `TLSv1.2`) | É a "geração" do túnel seguro do site. **TLS 1.3** é a geração mais nova e rápida; **TLS 1.2** já é antiga e mais limitada. |
| **Troca de Chaves (KEM)** | É o mecanismo usado para combinar a "senha secreta" da conversa. Se aparecer **`X25519MLKEM768`**, significa que o site já usa o **cadeado híbrido anti-quântico**! Se aparecer apenas `X25519`, `P-256` ou `ECDHE`, ainda é o modelo antigo. |
| **Chave Pública e Bits** (`RSA-2048`, `ECDSA-256`) | É o "RG digital" do site (certificado) que prova que você está no site verdadeiro e não num golpe. Chaves `RSA-2048` são mais antigas/pesadas; `ECDSA-256` é mais moderna — mas ambas ainda precisarão migrar para o novo padrão anti-quântico (`ML-DSA`). |
| **Handshake (ms)** | Quantos **milissegundos** o site levou para completar o "aperto de mão seguro". Usamos isso para comparar se os sites com proteção pós-quântica ficam mais lentos ou continuam rápidos. |
| **Expira (dias)** | Quantos dias faltam para o "RG digital" (certificado) do site vencer e precisar ser renovado. |

### 4. O que estamos vendo como resultado no Dashboard?
Quando você clica em **Iniciar Auditoria** na interface (`http://localhost:8501`), a tela se divide em 4 leituras simples:

1. **Os 4 Cartões no Topo (Resumo Executivo):**
   - **Total Auditado:** quantos sites foram testados e quantos responderam sem erro.
   - **% Vulnerável (Alg. de Shor):** qual porcentagem dos sites analisados ainda usa apenas cadeados antigos quebráveis por computadores quânticos.
   - **Score Médio de Risco (0 a 100):** a "temperatura de risco" geral da lista — quanto **menor** o número, **mais protegido** está o grupo.
   - **Latência Mediana TLS (ms):** o tempo típico que os sites levam para abrir a conexão segura.
2. **As Cores do Semáforo de Risco:**
   - 🔴 **Crítico (80 a 100):** site usa protocolo antigo (`TLS 1.2`) ou chave `RSA ≤ 2048` sem proteção quântica. É prioridade máxima de atualização.
   - 🟠 **Alto (50 a 79):** site bem configurado para o mundo atual (`TLS 1.3`), mas ainda sem defesa contra coleta futura (*Harvest Now, Decrypt Later*).
   - 🟢 **Pronto / Híbrido PQC (0 a 20):** site já ativou troca de chaves pós-quântica (`X25519MLKEM768` / `ML-KEM`) e já protege o tráfego de hoje contra decifragem futura.
3. **Os Gráficos Visuais:**
   - **Gráfico de Rosca:** mostra a fatia de cada tipo de chave (`RSA`, `ECDSA`, etc.) nos sites testados.
   - **Ranking de Exposição HNDL:** coloca no topo os sites mais urgentes de atualizar.
   - **Gráficos de Latência e Dispersão:** mostram se existe diferença de velocidade entre sites antigos, modernos clássicos e sites já com proteção pós-quântica.
4. **Tabela, Dossiê Individual e Exportação:**
   - Para cada site, o sistema gera uma **recomendação prática pronta** dizendo exatamente o que o administrador daquele site deve ativar (ex.: *"Atualizar para TLS 1.3 e habilitar ML-KEM-768"*). Você ainda pode filtrar, inspecionar um site por vez e baixar tudo em **CSV (Excel)** ou **JSON**.

---

## 📸 Preview do Dashboard

| Visão Executiva, KPIs & Ilusão de Borda | Ranking HNDL & Telemetria de Latência |
| :---: | :---: |
| ![Visão Executiva do Quantum Radar v2.0](docs/images/dashboard_overview.png) | ![Ranking HNDL e Latência TLS](docs/images/dashboard_telemetry.png) |

---

## 1. Visão Geral Técnica do Problema

A segurança da comunicação na Internet (bancos, órgãos governamentais, defesa, saúde e plataformas em nuvem) depende hoje de criptografia de chave pública clássica — principalmente **RSA** e **Curvas Elípticas (ECC/ECDSA/X25519)** — usadas no handshake TLS (HTTPS).

### Por que isso é um problema de Cibersegurança e Inteligência HOJE?

1. **Algoritmo de Shor (Ameaça Assimétrica):**
   Em 1994, Peter Shor demonstrou que um computador quântico criptograficamente relevante (CRQC) pode fatorar números inteiros grandes e resolver o problema do logaritmo discreto em tempo polinomial. Na prática, isso **quebra completamente RSA, Diffie-Hellman (DH/ECDH) e ECDSA**, independentemente de usar chaves de 2048 ou 4096 bits.

2. ***Harvest Now, Decrypt Later* (HNDL — "Colha Agora, Decifre Depois"):**
   Mesmo que computadores quânticos capazes de quebrar RSA-2048 ainda não estejam operacionais hoje, atores avançados (APTs e serviços de inteligência hostis) já podem **interceptar e armazenar tráfego criptografado atual** para decifrá-lo no futuro.
   - Para setores com dados de **longa vida útil sigilosa** (órgãos governamentais como `.gov.br`, sistema financeiro, defesa, pesquisas estratégicas e inteligência), o risco **já começou**.

3. **Padrões Oficiais do NIST (PQC):**
   Para mitigar a ameaça, o NIST (EUA) padronizou os primeiros algoritmos resistentes a computadores quânticos:
   - **FIPS 203 (`ML-KEM` / antigo CRYSTALS-Kyber):** Mecanismo de encapsulamento de chaves (substitui ECDH/X25519 na troca de chaves).
   - **FIPS 204 (`ML-DSA` / antigo CRYSTALS-Dilithium):** Assinaturas digitais (substitui RSA/ECDSA em certificados X.509).
   - **FIPS 205 (`SLH-DSA` / antigo SPHINCS+):** Assinaturas digitais baseadas em hash (alternativa conservadora de longo prazo).
   - **Transição Híbrida:** Grandes provedores (como Cloudflare e Google) já adotam troca de chaves híbrida no TLS 1.3 — como **`X25519MLKEM768`** — combinando segurança clássica e pós-quântica simultaneamente.

O **Quantum Radar** nasce para responder, com dados reais e rigor estatístico: **quão preparada está a infraestrutura web crítica (especialmente no Brasil e no mundo) para a era pós-quântica?**

---

## 2. Arquitetura do Sistema (Backend + Frontend)

O projeto foi desenhado com separação limpa entre **coleta de rede**, **motor analítico/estatístico**, **interface de inteligência** e **testes automatizados**.

```mermaid
flowchart LR
    subgraph Input["Entrada & Descoberta Passiva"]
        R["Dominio Raiz (ex: usp.br, caixa.gov.br)"]
        CT["subdomain_discovery.py - Certificate Transparency (crt.sh) + DNS Ativo"]
        T["data/targets.txt (25 dominios reais)"]
        R --> CT
    end

    subgraph Backend["Backend Python (src/)"]
        SC["scanner.py - Coleta Paralela TLS (Socket + RFC 8446 KeyShare + X.509)"]
        RE["risk_engine.py - Score NIST PQC + Ilusao de Borda (Pandas/NumPy)"]
    end

    subgraph Frontend["Frontend Executivo Minimalista (src/app.py)"]
        KPI["Cards KPI de Risco, HNDL e Latencia"]
        PLT["Graficos Plotly (Ilusao de Borda, Rosca, HNDL, Latencia)"]
        TBL["Tabela Filtravel + Dossie + Export CSV/JSON"]
    end

    subgraph QA["Qualidade (tests/)"]
        TST["test_risk_engine.py & test_subdomain_discovery.py (Pytest)"]
    end

    CT --> SC
    T --> SC
    SC -- "Lista de dicts tipados" --> RE
    RE -- "DataFrame + surface_tier + Metricas" --> KPI
    RE --> PLT
    RE --> TBL
    TST -. "Valida regras PQC e mocks crt.sh" .-> RE
```

### Análise de Superfície via Certificate Transparency (`crt.sh`) e a "Ilusão de Borda"

Uma descoberta recorrente em auditorias pós-quânticas reais é o fenômeno da **Ilusão de Borda**:
- A **vitrine** de grandes bancos e órgãos públicos (domínio raiz e `www.`) costuma ficar atrás de CDNs modernas (Cloudflare, Akamai, Azure Front Door), que já ativam troca de chaves híbrida **`X25519MLKEM768`** na borda.
- Porém, **subdomínios operacionais internos expostos** — como `vpn.*`, `mail.*`, `hml.*`, `api.*`, `auth.*` e `legado.*` — muitas vezes apontam diretamente para servidores próprios, rodando **TLS 1.2** e **RSA-2048** sem nenhuma proteção contra *Harvest Now, Decrypt Later* (HNDL).

Na **v2.0**, o módulo `src/subdomain_discovery.py` resolve isso de forma 100% passiva e ética:
1. Consulta os registros públicos de **Certificate Transparency (`https://crt.sh`)** — logs globais onde toda Autoridade Certificadora publica certificados emitidos;
2. Remove wildcards (`*.`), deduplica e prioriza subdomínios críticos (`api.`, `vpn.`, `mail.`, `portal.`, `app.`, `auth.`, `hml.`, `legado.`, `webmail.`);
3. Valida em paralelo quais hosts possuem **DNS ativo** (`ThreadPoolExecutor`) e ativa um fallback silencioso se o `crt.sh` sofrer limitação de taxa (`HTTP 429/503` ou timeout);
4. O `src/risk_engine.py` classifica cada alvo em **`Borda / Domínio Principal`** vs. **`Subdomínio Exposto (Infraestrutura)`** e gera o comparativo estatístico **`compare_surface_exposure()`**, exibido diretamente no gráfico **"Ilusão de Borda"** do dashboard.

### Como o Backend Funciona

1. **Coletor TLS Concorrente (`src/scanner.py`):**
   - `scan_domain(domain: str, timeout: float = 5.0) -> dict`:
     - Abre uma conexão TCP na porta `443` com timeout controlado e negocia o handshake SSL/TLS com suporte a **SNI** (*Server Name Indication*).
     - Mede a latência exata do handshake em milissegundos usando `time.perf_counter()`.
     - Extrai metadados da sessão negociada: `tls_version`, `cipher_suite` e `key_exchange_group`, utilizando uma sondagem passiva TLS 1.3 `ClientHello` (RFC 8446) em Python puro para detectar grupos clássicos (`X25519`, `P-256`) e grupos híbridos pós-quânticos reais (`X25519MLKEM768`, `SecP256r1MLKEM768`, `X25519Kyber768Draft00`).
     - Obtém o certificado X.509 em formato DER e faz o parsing estruturado com a biblioteca **`cryptography`**, extraindo `cert_sig_algorithm`, `public_key_type` (`RSA`, `ECDSA`, `Ed25519`), `public_key_bits` e `cert_days_remaining`.
     - Trata erros de rede (DNS, timeout, TLS handshake failure) retornando `status: "error"` sem interromper o lote.
   - `scan_batch(domains: list[str], max_workers: int = 10)`:
     - Usa `concurrent.futures.ThreadPoolExecutor` para auditar múltiplos domínios em paralelo com barra de progresso limpa no terminal.

2. **Motor de Risco & Estatística (`src/risk_engine.py`):**
   - Converte a saída do scanner em um `pandas.DataFrame` tipado e estruturado.
   - Calcula o **Índice de Risco Pós-Quântico (0 a 100)** e a classificação de exposição **HNDL** para cada domínio.
   - Gera **estatísticas agregadas** com `pandas` e `numpy`:
     - Média e mediana do score de risco;
     - Distribuição percentual por tipo de chave pública (`RSA`, `ECDSA`, `Ed25519`, etc.);
     - Comparação e correlação de latência (`handshake_ms`) por algoritmo/versão TLS;
     - Percentual de infraestrutura vulnerável ao Algoritmo de Shor.
   - Gera automaticamente a **recomendação técnica NIST PQC** específica para cada alvo (ex.: migrar troca de chaves para `ML-KEM-768` e assinatura de certificado para `ML-DSA-65`).

### Como o Frontend Funciona (`src/app.py`)

Interface interativa em **tema escuro estilo Cyber Threat Intelligence / SOC**, construída com **Streamlit + Plotly**:
- **Barra Lateral de Controle:** permite carregar os 25 alvos padrão de `data/targets.txt` ou colar domínios personalizados, configurar concorrência/timeout e disparar o scan ao vivo com feedback de progresso.
- **Painel de KPIs no Topo:**
  - Total de Domínios Auditados;
  - `% Vulnerável ao Algoritmo de Shor`;
  - `Score Médio de Risco PQC`;
  - `Latência Mediana de Handshake (ms)`.
- **Visualizações Interativas (Plotly):**
  - **Gráfico de Rosca:** Distribuição de Algoritmos Assimétricos (RSA vs. ECDSA vs. Ed25519 / PQC);
  - **Boxplot / Histograma:** Distribuição de latência (`handshake_ms`) comparada por tipo de criptografia;
  - **Ranking Visual de Exposição HNDL:** Domínios ordenados por criticidade pós-quântica.
- **Tabela de Diagnóstico & Relatório:** tabela interativa filtrável por nível de risco, protocolo TLS e tipo de chave, exibindo o plano de migração NIST de cada alvo + **botão para exportar o relatório completo em CSV**.

---

## 3. Metodologia Estatística do Score de Risco PQC

O motor de risco avalia cada domínio de **0 (mais seguro/pronto)** a **100 (crítico)** combinando versão do protocolo TLS, mecanismo de troca de chaves (*Key Exchange*) e robustez da chave pública do certificado X.509:

| Classificação | Faixa de Score | Critérios Técnicos | Exposição HNDL |
| :--- | :---: | :--- | :--- |
| 🔴 **Risco Crítico** | **80 – 100** | TLS 1.2 ou inferior, chaves `RSA <= 2048` bits e/ou troca de chaves puramente clássica sem suporte híbrido PQC. | **Crítica** (Tráfego facilmente coletável e vulnerável à quebra futura sem mitigação moderna) |
| 🟠 **Risco Alto** | **50 – 79** | TLS 1.3 com troca de chaves clássica (`X25519` / `P-256`) e certificado `ECDSA` ou `RSA` tradicional. | **Alta** (Boa higiene clássica, mas ainda 100% quebrável pelo Algoritmo de Shor) |
| 🟢 **Pronto / Híbrido PQC** | **0 – 20** | Negociação híbrida pós-quântica detectada (ex.: `X25519MLKEM768` / `Kyber` / `ML-KEM`) ou algoritmos aprovados pelo NIST PQC. | **Mitigada / Baixa** (Confidencialidade protegida contra coleta HNDL na troca de chaves) |

### Mapeamento de Migração Recomendado (NIST PQC)

| Função Criptográfica | Algoritmo Clássico Detectado | Recomendação NIST Pós-Quântica |
| :--- | :--- | :--- |
| **Troca de Chaves (KEM)** | `X25519`, `secp256r1 (P-256)`, `RSA Key Exchange` | Híbrido `X25519MLKEM768` → **`ML-KEM-768` (FIPS 203)** (ou `ML-KEM-1024` para alto sigilo) |
| **Assinatura de Certificado** | `RSA-2048/4096`, `ECDSA P-256/P-384`, `Ed25519` | **`ML-DSA-65` (FIPS 204)** (ou `SLH-DSA` / FIPS 205 para CAs raiz de longuíssimo prazo) |

---

## 4. Estrutura do Repositório (O que Fica Visível no GitHub)

```text
Quantum_Radar/
├── data/
│   └── targets.txt             # 25 domínios reais (big techs, bancos BR, gov.br, universidades, pesquisa)
├── docs/
│   └── images/                 # Prints do dashboard exibidos neste README
├── src/
│   ├── __init__.py                 # Inicialização e metadados do pacote (v2.0.0)
│   ├── subdomain_discovery.py      # Descoberta passiva via Certificate Transparency (crt.sh) + DNS ativo
│   ├── scanner.py                  # Coletor TLS concorrente (sockets, RFC 8446 KeyShare, X.509, telemetria ms)
│   ├── risk_engine.py              # Score NIST PQC, superfície (Borda vs. Subdomínios) e estatística
│   └── app.py                      # Dashboard Executivo Ultra-Minimalista em Streamlit + Plotly
├── tests/
│   ├── test_risk_engine.py         # Testes unitários do motor de risco e comparativo de superfície
│   └── test_subdomain_discovery.py # Testes com unittest.mock para crt.sh e fallback DNS offline
├── requirements.txt            # Dependências Python exatas para reprodução do ambiente
└── README.md                   # Documentação técnica completa
```

### O que um Recrutador ou Avaliador Técnico vê neste Repositório?
- **Código limpo e profissional:** tipagem estática (`typing`), docstrings claras, funções pequenas e responsabilidade única por módulo.
- **Domínio de um tema de fronteira:** Criptografia Pós-Quântica é uma das pautas prioritárias de governos, bancos centrais e agências de segurança/inteligência para os próximos 10 anos.
- **Engenharia verificável:** testes unitários reais (`pytest`) provando que as regras de negócio de risco funcionam em cenários determinísticos.
- **Visão analítica (Dados + Segurança):** não é apenas um script de terminal — transforma telemetria bruta de rede em inteligência acionável.

---

## 5. Habilidades e Competências Desenvolvidas neste Projeto

Este projeto foi estruturado também como **laboratório prático de formação** para carreiras em **Cibersegurança, Threat Intelligence, Perícia Digital (PF) e Inteligência Cibernética (ABIN)**:

| Pilar | Habilidades Práticas Construídas |
| :--- | :--- |
| **Redes & Protocolos** | Handshake TCP/TLS na prática, SNI, diferença entre TLS 1.2 e TLS 1.3, suítes de cifras (*cipher suites*), medição de latência de rede. |
| **Criptografia & PKI** | Leitura programática de certificados digitais X.509 (DER), diferenciação entre RSA, ECDSA e Ed25519, validade de certificados e vulnerabilidade ao Algoritmo de Shor. |
| **Padrões Pós-Quânticos (PQC)** | Conhecimento aplicado das normas **NIST FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`) e FIPS 205 (`SLH-DSA`)** e do modelo de ameaça *Harvest Now, Decrypt Later*. |
| **Engenharia Python** | Código modular, `type hints`, tratamento defensivo de exceções de rede, concorrência com `ThreadPoolExecutor` e isolamento de ambientes (`venv`). |
| **Análise Estatística** | Manipulação de datasets com `pandas` e `numpy`, distribuição de risco, mediana vs. média de latência e geração de indicadores de exposição. |
| **Visualização de Inteligência** | Construção de dashboards executivos e técnicos em **Streamlit + Plotly** com filtros dinâmicos e exportação de evidências em CSV. |
| **Qualidade & Engenharia Segura** | Testes unitários com `pytest` para validar lógica crítica de segurança sem depender de rede externa. |

---

## 🎯 Guia de Estudo & Defesa Técnica (Entrevistas em Cibersegurança / PF / ABIN)

Se você está usando este projeto para aprender ou apresentá-lo em uma entrevista técnica, domine estes **3 pontos-chave** diretamente do código:

1. **No `src/scanner.py` — Fluxo do Handshake TLS & Prevenção de Falsos Positivos:**
   - Entenda as etapas do handshake na porta `443`: conexão TCP → `ClientHello` (SNI + versões + grupos suportados) → `ServerHello` / `HelloRetryRequest` → envio do certificado X.509 com a chave pública (`RSA` ou `ECDSA`) → derivação da chave de sessão.
   - **Detalhe avançado:** o módulo `ssl` padrão do Python não expõe o grupo `key_share` negociado no TLS 1.3. Em vez de assumir erroneamente que todo TLS 1.3 é pós-quântico, o `scanner.py` faz uma **sondagem binária RFC 8446** lendo o código IANA real de 2 bytes na extensão `key_share` (`0x0033`) validando `supported_versions == 0x0304` (`0x11EC` = `X25519MLKEM768`, `0x11EB` = `SecP256r1MLKEM768`, `0x001D` = `X25519`, `0x0017` = `P-256`). Quando o grupo não é exposto, marca explicitamente como **`Clássico / Não exposto pelo cliente TLS`** — zero falso positivo.
   - **Achado real de inteligência (CDN Edge vs. Certificado X.509):** em auditorias ao vivo, domínios como `bb.com.br` (Cloudflare), `bradesco.com.br` (Akamai) e `bcb.gov.br` (Azure) já negociam **ML-KEM-768 híbrido na borda CDN** (mitigando HNDL na troca de chaves), enquanto `gov.br` (`P-256`), `github.com` (`X25519`) e `usp.br` (`TLS 1.2`) ainda usam troca clássica. Mesmo nos domínios com KEM híbrido, **os certificados X.509 ainda são clássicos (`RSA-2048`/`ECDSA-256`)** — por isso o painel separa claramente *exposição HNDL (KEM)* de *certificados clássicos vulneráveis a Shor*.

2. **No `src/risk_engine.py` — Estatística Aplicada (Score, P95 e Correlação de Pearson):**
   - Revise a função `evaluate_record()` para explicar como cada faixa de pontuação (`0–20`, `50–79`, `80–100`) pondera protocolo TLS, grupo KeyShare e tamanho da chave RSA/ECDSA.
   - Observe a tabela de latência (**Média, Mediana e Percentil P95**) e a **Correlação de Pearson (`r`)** entre `handshake_ms` e `risk_score`: valores baixos próximos de zero (ex.: `r ≈ +0.07`) são um excelente argumento técnico baseado em evidência — demonstram que **adotar criptografia híbrida pós-quântica (`X25519MLKEM768`) não impõe degradação linear perceptível na latência de rede**.

3. **Por que o Algoritmo de Shor quebra RSA e ECDSA?**
   - **RSA** depende da dificuldade de fatorar inteiros grandes; **ECDSA / ECDH / X25519** dependem do problema do logaritmo discreto em curvas elípticas. O Algoritmo de Shor resolve ambos em tempo polinomial em computadores quânticos tolerantes a falhas — motivando a migração para problemas baseados em reticulados (**ML-KEM / FIPS 203** e **ML-DSA / FIPS 204**).

---

## 6. Como Executar

### Pré-requisitos
- **Python 3.10+** (recomendado Python 3.12+ com OpenSSL 3.2+ para maior suporte à detecção de grupos TLS/PQC).

### 1. Clonar e preparar o ambiente virtual

**Windows (PowerShell):**
```powershell
git clone https://github.com/Telhum/Quantum_Radar.git
cd Quantum_Radar
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**Linux / macOS:**
```bash
git clone https://github.com/Telhum/Quantum_Radar.git
cd Quantum_Radar
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Executar o Dashboard Interativo (Frontend + Backend ao Vivo)
```bash
streamlit run src/app.py
```
O dashboard abrirá automaticamente em `http://localhost:8501`.

### 3. Executar uma Varredura Rápida via Terminal (CLI)
```bash
python -m src.scanner
```

### 4. Rodar os Testes Unitários (`pytest`)
```bash
pytest -v
```

---

## 7. Ética, Legalidade e Uso Responsável

O **Quantum Radar** realiza exclusivamente **handshakes TLS padrão na porta 443** — o mesmo procedimento que qualquer navegador web executa ao abrir um site HTTPS.
- **Não** realiza varredura de portas invasiva, força bruta, enumeração de vulnerabilidades de aplicação ou qualquer tentativa de exploração.
- Ainda assim, recomenda-se respeitar limites razoáveis de concorrência (`max_workers`) e auditar domínios dentro de propósitos educacionais, pesquisa acadêmica, defesa cibernética ou com autorização formal.

---

## 8. Próximos Passos (Roadmap de Evolução)

- [ ] **Handshake PQC Completo (`oqs-python` / OpenSSL 3.5+):** além da sondagem de `selected_group` via `ClientHello`/HRR já implementada, concluir o encapsulamento completo `X25519MLKEM768` para medir o overhead real de latência ponta a ponta.
- [ ] **Análise da Cadeia Completa de Certificados (PKI Chain):** auditar não apenas o certificado folha (*leaf*), mas também CAs intermediárias e raízes.
- [ ] **Série Histórica (SQLite / PostgreSQL):** armazenar varreduras periódicas para medir a evolução mensal da adoção PQC no Brasil (`gov.br`, bancos e universidades).
- [ ] **Pipeline CI/CD (GitHub Actions):** rodar `pytest`, `ruff`/`flake8` e `mypy` automaticamente a cada pull request.
- [ ] **Relatório Executivo em PDF / JSON STIX:** exportar laudos prontos para times de GRC, Blue Team e gestão de risco.
