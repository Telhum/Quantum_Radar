# Quantum Radar

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square)
![TLS](https://img.shields.io/badge/Protocol-TLS%201.2%20%7C%201.3%20%7C%20RFC%208446-0F172A?style=flat-square)
![NIST PQC](https://img.shields.io/badge/NIST-FIPS%20203%20%7C%20204%20%7C%20205-2563EB?style=flat-square)
![Pytest](https://img.shields.io/badge/Tests-14%20passed-10B981?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-64748B?style=flat-square)

Auditoria passiva de prontidão pós-quântica (PQC) em domínios HTTPS reais via inspeção de handshakes TLS, sondagem binária de extensão `key_share` (RFC 8446) e descoberta de subdomínios via Certificate Transparency (`crt.sh`).

## Motivação

Com a padronização dos algoritmos pós-quânticos pelo NIST (FIPS 203 `ML-KEM`, FIPS 204 `ML-DSA` e FIPS 205 `SLH-DSA`), grandes provedores de borda começaram a ativar troca de chaves híbrida (`X25519MLKEM768`) por padrão. Desenvolvi o **Quantum Radar** para responder duas perguntas práticas com dados reais da rede brasileira e internacional:

1. Quais domínios de bancos, órgãos públicos e provedores já negociam troca de chaves híbrida resistente ao cenário *Harvest Now, Decrypt Later* (HNDL) — sem cair em falsos positivos de assumir que todo TLS 1.3 é pós-quântico?
2. Qual a diferença real entre a vitrine do domínio principal (geralmente atrás de CDN) e os subdomínios operacionais expostos (`api.`, `vpn.`, `mail.`, `hml.`) descobertos passivamente via logs de Certificate Transparency?

## Preview do Dashboard

| Visão Executiva, KPIs e Comparativo de Superfície | Ranking HNDL e Telemetria de Latência |
| :---: | :---: |
| ![Visão Executiva do Quantum Radar](docs/images/dashboard_overview.png) | ![Ranking HNDL e Latência TLS](docs/images/dashboard_telemetry.png) |

## Principais Achados Experimentais

Nos testes ao vivo sobre os 25 domínios de `data/targets.txt` (bancos brasileiros, `.gov.br`, universidades e provedores globais):

- **Adoção concentrada na borda CDN:** 79,2% dos domínios principais analisados já negociaram troca de chaves híbrida (`X25519MLKEM768` ou `SecP256r1MLKEM768`), impulsionados diretamente por terminação em borda — como `bb.com.br` (`104.18.29.245`, Cloudflare), `bradesco.com.br` (`2.18.20.72`, Akamai) e `bcb.gov.br` (`150.171.110.40`, Azure Front Door).
- **Exposição residual em serviços diretos:** domínios sem camada CDN PQC permaneceram em troca clássica ou protocolo legado, incluindo `gov.br` (`P-256`), `github.com` (`X25519`), `caixa.gov.br` (`RSA-2048` clássico) e `usp.br` (`TLSv1.2`, `ECDHE` clássico).
- **100% dos certificados X.509 ainda são clássicos:** mesmo nos alvos com `ML-KEM-768` ativo na troca de chaves (mitigando HNDL), nenhum certificado folha observado utilizava `ML-DSA` — todos ainda dependiam de assinaturas `ECDSA-256` (52%) ou `RSA-2048/4096` (48%).
- **Baixa correlação entre segurança PQC e latência:** a correlação de Pearson medida entre latência de handshake (`handshake_ms`) e score de risco permaneceu baixa (`r = +0.242`, mediana global de `98.0 ms`), indicando que a adoção de `X25519MLKEM768` na borda não degrada linearmente o tempo de negociação TLS.

## Arquitetura

```mermaid
flowchart LR
    subgraph Descoberta["Entrada e Descoberta Passiva"]
        R["Dominio Raiz"] --> CT["subdomain_discovery.py (crt.sh + DNS paralelo)"]
        T["data/targets.txt (25 dominios)"]
    end

    subgraph Coleta["Coleta TLS (src/scanner.py)"]
        TLS["Handshake SSL/TLS 443 + Parsing X.509"]
        PRB["Sondagem RFC 8446 ClientHello/HRR (extensao 0x0033)"]
    end

    subgraph Analise["Motor Estatistico (src/risk_engine.py)"]
        SCR["Score PQC (0-100) + Classificacao HNDL"]
        SRF["Comparativo Borda vs. Subdominios (surface_tier)"]
    end

    subgraph UI["Interface (src/app.py)"]
        DASH["Dashboard Streamlit + Plotly + Export CSV/JSON"]
    end

    CT --> TLS
    T --> TLS
    TLS --> PRB --> SCR --> SRF --> DASH
```

### Detecção Real de KeyShare sem Falsos Positivos

O módulo `ssl` padrão do Python não expõe diretamente o grupo `key_share` negociado no TLS 1.3. Para evitar inferências imprecisas, `src/scanner.py` envia um `ClientHello` RFC 8446 anunciando `X25519MLKEM768` (`0x11EC`), `SecP256r1MLKEM768` (`0x11EB`), `X25519Kyber768Draft00` (`0x6399`), `X25519` (`0x001D`) e `P-256` (`0x0017`), valida `supported_versions == 0x0304` na resposta e extrai o código IANA exato da extensão `0x0033`. Se o servidor não expor o grupo, o campo é registrado explicitamente como `Clássico / Não exposto pelo cliente TLS`.

### Análise de Superfície (`crt.sh`)

O módulo `src/subdomain_discovery.py` consulta `https://crt.sh/?q=%.{dominio}&output=json`, remove wildcards (`*.`), prioriza prefixos operacionais (`api.`, `vpn.`, `mail.`, `portal.`, `app.`, `auth.`, `hml.`, `legado.`, `webmail.`) e filtra apenas hosts com DNS ativo via `ThreadPoolExecutor`. Em caso de HTTP 429/503 ou timeout do `crt.sh`, aplica fallback silencioso sobre prefixos comuns filtrados por DNS.

## Metodologia Estatística

| Classificação | Faixa de Score | Critérios | Exposição HNDL |
| :--- | :---: | :--- | :--- |
| Pronto / Híbrido PQC | 0 – 20 | Negociação verificada de grupo híbrido PQC (`X25519MLKEM768`, `SecP256r1MLKEM768`, `Kyber`) | Baixa (Mitigada) |
| Risco Alto | 50 – 79 | TLS 1.3 com troca de chaves clássica (`X25519`/`P-256`) e certificado tradicional (`ECDSA`/`RSA ≥ 3072`) | Alta |
| Risco Crítico | 80 – 100 | TLS 1.2 ou inferior, ou certificado `RSA ≤ 2048` sem troca híbrida PQC | Crítica |

O motor (`src/risk_engine.py`) calcula média, mediana, desvio padrão do score, distribuição percentual de chaves públicas, percentil P95 de latência por perfil criptográfico, correlação de Pearson entre latência e risco e comparativo agregado por camada (`Borda / Domínio Principal` vs. `Subdomínio Exposto`).

## Estrutura do Repositório

```text
Quantum_Radar/
├── data/
│   └── targets.txt
├── docs/
│   └── images/
│       ├── dashboard_overview.png
│       └── dashboard_telemetry.png
├── src/
│   ├── __init__.py
│   ├── subdomain_discovery.py
│   ├── scanner.py
│   ├── risk_engine.py
│   └── app.py
├── tests/
│   ├── test_risk_engine.py
│   └── test_subdomain_discovery.py
├── .gitignore
├── requirements.txt
└── README.md
```

## Execução

```bash
git clone https://github.com/Telhum/Quantum_Radar.git
cd Quantum_Radar
python -m venv .venv
```

Ative o ambiente virtual e instale as dependências:

```powershell
# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

```bash
# Linux / macOS
source .venv/bin/activate
pip install -r requirements.txt
```

Para subir o dashboard, rodar o coletor via terminal ou executar a suíte de testes:

```bash
streamlit run src/app.py
python -m src.scanner
pytest -v
```

## Escopo e Ética

A ferramenta executa exclusivamente handshakes TLS padrão na porta 443 e consultas públicas aos logs de Certificate Transparency (`crt.sh`). Não realiza varredura invasiva de portas, enumeração ativa agressiva nem exploração de vulnerabilidades.
