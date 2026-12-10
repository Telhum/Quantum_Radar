"""Motor de risco pós-quântico (NIST PQC) e análise estatística do Quantum Radar.

Avalia vulnerabilidade ao Algoritmo de Shor e exposição ao cenário
"Harvest Now, Decrypt Later" (HNDL), classifica cada domínio de 0 a 100,
calcula estatísticas agregadas (pandas/numpy) e recomenda equivalentes NIST
(FIPS 203 ML-KEM, FIPS 204 ML-DSA e FIPS 205 SLH-DSA).
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Tuple

import numpy as np
import pandas as pd

# Padrões reconhecidos como troca de chaves ou assinatura pós-quântica (NIST PQC / Híbrido)
PQC_KEM_KEYWORDS: Tuple[str, ...] = (
    "MLKEM",
    "ML-KEM",
    "KYBER",
    "FRODOKEM",
    "BIKE",
    "HQC",
    "PQC",
)

PQC_SIG_KEYWORDS: Tuple[str, ...] = (
    "MLDSA",
    "ML-DSA",
    "DILITHIUM",
    "SLHDSA",
    "SLH-DSA",
    "SPHINCS",
    "FALCON",
    "FN-DSA",
)

LEGACY_TLS_VERSIONS: Tuple[str, ...] = (
    "TLSv1.2",
    "TLSv1.1",
    "TLSv1.0",
    "TLSv1",
    "SSLv3",
    "SSLv2",
)

SURFACE_TIER_EDGE = "Borda / Domínio Principal"
SURFACE_TIER_SUBDOMAIN = "Subdomínio Exposto (Infraestrutura)"

# Sufixos públicos compostos mais comuns no Brasil e exterior (evita classificar bb.com.br como subdomínio)
MULTI_PART_PUBLIC_SUFFIXES: Tuple[str, ...] = (
    "com.br",
    "gov.br",
    "org.br",
    "net.br",
    "edu.br",
    "mil.br",
    "jus.br",
    "leg.br",
    "co.uk",
    "gov.uk",
    "ac.uk",
    "org.uk",
    "com.au",
    "gov.au",
)


def classify_surface_tier(domain: Optional[str], root_domain: Optional[str] = None) -> str:
    """Classifica um alvo entre Borda/Domínio Principal ou Subdomínio Exposto.

    Args:
        domain: Hostname auditado (ex.: ``"bb.com.br"``, ``"www.usp.br"``, ``"vpn.usp.br"``).
        root_domain: Domínio raiz opcional quando a auditoria foi originada de uma descoberta
            de superfície específica.
    """
    host = str(domain or "").strip().lower().rstrip(".")
    if not host:
        return SURFACE_TIER_SUBDOMAIN

    if root_domain:
        clean_root = str(root_domain).strip().lower().rstrip(".")
        if clean_root.startswith("www.") and len(clean_root) > 4:
            clean_root = clean_root[4:]
        if host == clean_root or host == f"www.{clean_root}":
            return SURFACE_TIER_EDGE
        return SURFACE_TIER_SUBDOMAIN

    base = host[4:] if host.startswith("www.") and len(host) > 4 else host

    for suffix in MULTI_PART_PUBLIC_SUFFIXES:
        if base == suffix:
            return SURFACE_TIER_EDGE
        if base.endswith(f".{suffix}"):
            prefix = base[: -(len(suffix) + 1)]
            return SURFACE_TIER_EDGE if "." not in prefix else SURFACE_TIER_SUBDOMAIN

    parts = [p for p in base.split(".") if p]
    return SURFACE_TIER_EDGE if len(parts) <= 2 else SURFACE_TIER_SUBDOMAIN


def is_pqc_key_exchange(key_exchange_group: Optional[str]) -> bool:
    """Verifica estritamente se o grupo KeyShare negociado possui componente PQC/híbrido.

    Qualquer grupo clássico, vazio ou marcado como 'Não exposto pelo cliente TLS'
    retorna ``False`` para impedir falsos positivos.
    """
    if not key_exchange_group:
        return False
    normalized = key_exchange_group.upper()
    if "NÃO EXPOSTO" in normalized or "NAO EXPOSTO" in normalized or "CLÁSSICO" in normalized:
        return False
    return any(keyword in normalized for keyword in PQC_KEM_KEYWORDS)


def is_pqc_certificate(public_key_type: Optional[str], cert_sig_algorithm: Optional[str]) -> bool:
    """Verifica se o certificado X.509 já utiliza algoritmo de assinatura pós-quântico."""
    combined = f"{public_key_type or ''} {cert_sig_algorithm or ''}".upper()
    return any(keyword in combined for keyword in PQC_SIG_KEYWORDS)


def _is_legacy_tls(tls_version: Optional[str]) -> bool:
    """Indica se a versão TLS negociada é TLS 1.2 ou inferior."""
    if not tls_version:
        return True
    ver = tls_version.strip()
    if ver == "TLSv1.3":
        return False
    return any(ver.startswith(legacy) for legacy in LEGACY_TLS_VERSIONS)


def evaluate_record(record: Dict[str, Any]) -> Dict[str, Any]:
    """Calcula score PQC, classificação, exposição HNDL e recomendação NIST para um alvo.

    Faixas de pontuação (conforme diretrizes NIST PQC & HNDL):
        - **Pronto / Híbrido PQC (0–20):** negociação híbrida PQC (ex.: X25519MLKEM768 / Kyber)
          ou algoritmos aprovados pelo NIST PQC.
        - **Risco Alto (50–79):** TLS 1.3 com troca de chaves clássica (X25519/P-256) e
          certificado ECDSA/Ed25519/RSA (>= 3072 bits) tradicional.
        - **Risco Crítico (80–100):** TLS 1.2 ou inferior, chaves RSA <= 2048 bits ou
          troca de chaves puramente clássica sem suporte híbrido PQC em perfil legado.
    """
    if record.get("status") != "success":
        return {
            "risk_score": np.nan,
            "risk_level": "Erro",
            "hndl_exposure": "Indisponível",
            "shor_vulnerable": False,
            "cert_classical_shor": False,
            "pqc_ready": False,
            "nist_recommendation": "Verificar conectividade/DNS na porta 443 e repetir a auditoria.",
        }

    tls_version = str(record.get("tls_version") or "Unknown")
    key_exchange = str(record.get("key_exchange_group") or "")
    pub_type = str(record.get("public_key_type") or "Unknown").upper()
    pub_bits = int(record.get("public_key_bits") or 0)
    sig_alg = str(record.get("cert_sig_algorithm") or "")
    days_remaining = record.get("cert_days_remaining")

    has_pqc_kem = is_pqc_key_exchange(key_exchange)
    has_pqc_cert = is_pqc_certificate(pub_type, sig_alg)
    legacy_tls = _is_legacy_tls(tls_version)
    weak_rsa = pub_type == "RSA" and (pub_bits == 0 or pub_bits <= 2048)

    # 1. Pronto / Híbrido PQC (Score 0–20)
    if has_pqc_kem or has_pqc_cert:
        if has_pqc_kem and has_pqc_cert:
            score = 5
            recommendation = (
                "Arquitetura completa NIST PQC (ML-KEM + ML-DSA). Manter monitoramento "
                "de atualização de padrões FIPS 203/204 e rotação regular de certificados."
            )
        else:
            # Troca de chaves híbrida PQC (protege confidencialidade contra HNDL hoje),
            # com certificado X.509 ainda clássico (RSA/ECDSA).
            score = 15 if pub_type == "RSA" else 12
            if weak_rsa:
                score = 18
            if isinstance(days_remaining, (int, float)) and days_remaining < 30:
                score = min(20, score + 2)
            recommendation = (
                f"Troca híbrida PQC ativa ({key_exchange}) mitigando HNDL na borda TLS. "
                f"Atenção: certificado X.509 ainda é clássico ({pub_type}-{pub_bits}) — "
                "planejar migração da assinatura para ML-DSA-65 (FIPS 204) ou SLH-DSA (FIPS 205)."
            )

        return {
            "risk_score": int(score),
            "risk_level": "Pronto / Híbrido PQC",
            "hndl_exposure": "Baixa (Mitigada)",
            "shor_vulnerable": False,
            "cert_classical_shor": not has_pqc_cert,
            "pqc_ready": True,
            "nist_recommendation": recommendation,
        }

    # 2. Risco Crítico (Score 80–100): TLS <= 1.2 ou RSA <= 2048 sem PQC
    if legacy_tls or weak_rsa:
        if legacy_tls and weak_rsa:
            score = 95
        elif legacy_tls:
            # TLS 1.1/1.0 ainda mais crítico que TLS 1.2
            score = 98 if not tls_version.startswith("TLSv1.2") else 88
        else:
            # TLS 1.3 porém certificado RSA <= 2048 bits sem troca híbrida PQC
            score = 84

        if "RSA KEY EXCHANGE" in key_exchange.upper():
            score = min(100, score + 5)
        if isinstance(days_remaining, (int, float)) and days_remaining < 15:
            score = min(100, score + 3)

        actions: List[str] = []
        if legacy_tls:
            actions.append("Atualizar protocolo para TLS 1.3")
        actions.append("habilitar troca de chaves híbrida X25519MLKEM768 / ML-KEM-768 (FIPS 203)")
        if weak_rsa:
            actions.append("substituir certificado RSA-2048 por ECDSA P-256 (transição) e ML-DSA-65 (FIPS 204)")
        else:
            actions.append("planejar migração da assinatura do certificado para ML-DSA-65 (FIPS 204)")

        recommendation = "; ".join(actions) + "."

        return {
            "risk_score": int(min(100, max(80, score))),
            "risk_level": "Crítico",
            "hndl_exposure": "Crítica",
            "shor_vulnerable": True,
            "cert_classical_shor": True,
            "pqc_ready": False,
            "nist_recommendation": recommendation,
        }

    # 3. Risco Alto (Score 50–79): TLS 1.3 com troca de chaves clássica e cert tradicional forte
    if pub_type == "ED25519" or pub_type == "ED448":
        score = 60
    elif pub_type == "ECDSA":
        score = 65 if pub_bits <= 256 else 62
    elif pub_type == "RSA" and pub_bits >= 3072:
        score = 72
    else:
        score = 70

    if isinstance(days_remaining, (int, float)) and days_remaining < 15:
        score = min(79, score + 4)

    recommendation = (
        "Ativar troca de chaves híbrida X25519MLKEM768 / ML-KEM-768 (FIPS 203) no TLS 1.3 "
        "para neutralizar HNDL e planejar assinatura de certificado em ML-DSA-65 (FIPS 204)."
    )

    return {
        "risk_score": int(min(79, max(50, score))),
        "risk_level": "Alto",
        "hndl_exposure": "Alta",
        "shor_vulnerable": True,
        "cert_classical_shor": True,
        "pqc_ready": False,
        "nist_recommendation": recommendation,
    }


def analyze_results(
    scan_results: Iterable[Dict[str, Any]] | pd.DataFrame,
    root_domain: Optional[str] = None,
) -> pd.DataFrame:
    """Enriquece os resultados do scanner em um DataFrame com métricas de risco NIST PQC e `surface_tier`."""
    if isinstance(scan_results, pd.DataFrame):
        df = scan_results.copy()
    else:
        df = pd.DataFrame(list(scan_results))

    if df.empty:
        return pd.DataFrame(
            columns=[
                "domain",
                "surface_tier",
                "status",
                "error_message",
                "tls_version",
                "cipher_suite",
                "key_exchange_group",
                "cert_sig_algorithm",
                "public_key_type",
                "public_key_bits",
                "handshake_ms",
                "cert_days_remaining",
                "risk_score",
                "risk_level",
                "hndl_exposure",
                "shor_vulnerable",
                "cert_classical_shor",
                "pqc_ready",
                "nist_recommendation",
            ]
        )

    evaluations = [evaluate_record(row) for row in df.to_dict(orient="records")]
    eval_df = pd.DataFrame(evaluations, index=df.index)

    for col in eval_df.columns:
        df[col] = eval_df[col]

    df["surface_tier"] = df["domain"].apply(
        lambda d: classify_surface_tier(d, root_domain=root_domain)
    )

    df["handshake_ms"] = pd.to_numeric(df["handshake_ms"], errors="coerce")
    df["public_key_bits"] = pd.to_numeric(df["public_key_bits"], errors="coerce")
    df["cert_days_remaining"] = pd.to_numeric(df["cert_days_remaining"], errors="coerce")
    df["risk_score"] = pd.to_numeric(df["risk_score"], errors="coerce")

    return df


def compare_surface_exposure(df: pd.DataFrame) -> pd.DataFrame:
    """Compara Score Médio PQC, % de adoção ML-KEM e latência mediana entre Borda vs. Subdomínios."""
    columns = [
        "surface_tier",
        "targets_count",
        "mean_risk_score",
        "pqc_adoption_pct",
        "median_handshake_ms",
    ]
    if df.empty or "status" not in df.columns:
        return pd.DataFrame(columns=columns)

    ok_df = df[df["status"] == "success"].copy()
    if ok_df.empty:
        return pd.DataFrame(columns=columns)

    if "surface_tier" not in ok_df.columns:
        ok_df["surface_tier"] = ok_df["domain"].apply(classify_surface_tier)

    rows: List[Dict[str, Any]] = []
    tier_order = [SURFACE_TIER_EDGE, SURFACE_TIER_SUBDOMAIN]
    extra_tiers = [t for t in ok_df["surface_tier"].dropna().unique().tolist() if t not in tier_order]

    for tier in tier_order + extra_tiers:
        grp = ok_df[ok_df["surface_tier"] == tier]
        if grp.empty:
            continue
        scores = grp["risk_score"].dropna().to_numpy(dtype=float)
        latencies = grp["handshake_ms"].dropna().to_numpy(dtype=float)
        rows.append(
            {
                "surface_tier": tier,
                "targets_count": int(len(grp)),
                "mean_risk_score": round(float(np.mean(scores)), 2) if len(scores) else 0.0,
                "pqc_adoption_pct": round(float(grp["pqc_ready"].mean() * 100.0), 1),
                "median_handshake_ms": round(float(np.median(latencies)), 2) if len(latencies) else 0.0,
            }
        )

    return pd.DataFrame(rows, columns=columns)


def compute_summary_metrics(df: pd.DataFrame) -> Dict[str, Any]:
    """Calcula estatísticas agregadas de risco, algoritmos, latência e exposição HNDL."""
    total_audited = int(len(df))
    if total_audited == 0:
        return {
            "total_audited": 0,
            "successful_scans": 0,
            "failed_scans": 0,
            "vulnerable_shor_pct": 0.0,
            "pqc_ready_pct": 0.0,
            "cert_classical_pct": 0.0,
            "mean_risk_score": 0.0,
            "median_risk_score": 0.0,
            "std_risk_score": 0.0,
            "mean_handshake_ms": 0.0,
            "median_handshake_ms": 0.0,
            "public_key_distribution_pct": {},
            "risk_level_distribution": {},
            "latency_by_algorithm": {},
            "latency_risk_correlation": None,
            "hndl_ranking": pd.DataFrame(),
        }

    ok_df = df[df["status"] == "success"].copy()
    successful_scans = int(len(ok_df))
    failed_scans = total_audited - successful_scans

    if successful_scans == 0:
        return {
            "total_audited": total_audited,
            "successful_scans": 0,
            "failed_scans": failed_scans,
            "vulnerable_shor_pct": 0.0,
            "pqc_ready_pct": 0.0,
            "cert_classical_pct": 0.0,
            "mean_risk_score": 0.0,
            "median_risk_score": 0.0,
            "std_risk_score": 0.0,
            "mean_handshake_ms": 0.0,
            "median_handshake_ms": 0.0,
            "public_key_distribution_pct": {},
            "risk_level_distribution": {"Erro": failed_scans},
            "latency_by_algorithm": {},
            "latency_risk_correlation": None,
            "hndl_ranking": pd.DataFrame(),
        }

    scores = ok_df["risk_score"].dropna().to_numpy(dtype=float)
    latencies = ok_df["handshake_ms"].dropna().to_numpy(dtype=float)

    vulnerable_shor_pct = round(float(ok_df["shor_vulnerable"].mean() * 100.0), 1)
    pqc_ready_pct = round(float(ok_df["pqc_ready"].mean() * 100.0), 1)
    cert_classical_pct = (
        round(float(ok_df["cert_classical_shor"].mean() * 100.0), 1)
        if "cert_classical_shor" in ok_df.columns
        else 100.0
    )

    mean_risk = round(float(np.mean(scores)), 2) if len(scores) else 0.0
    median_risk = round(float(np.median(scores)), 2) if len(scores) else 0.0
    std_risk = round(float(np.std(scores, ddof=0)), 2) if len(scores) else 0.0

    mean_ms = round(float(np.mean(latencies)), 2) if len(latencies) else 0.0
    median_ms = round(float(np.median(latencies)), 2) if len(latencies) else 0.0

    # Distribuição percentual por tipo de chave pública
    key_counts = ok_df["public_key_type"].fillna("Unknown").value_counts(normalize=True) * 100.0
    public_key_distribution_pct = {
        str(k): round(float(v), 2) for k, v in key_counts.items()
    }

    # Distribuição de níveis de risco
    level_counts = df["risk_level"].fillna("Erro").value_counts()
    risk_level_distribution = {str(k): int(v) for k, v in level_counts.items()}

    # Comparação estatística de latência por perfil criptográfico
    ok_df["crypto_profile"] = np.where(
        ok_df["pqc_ready"],
        "Híbrido PQC (" + ok_df["public_key_type"].fillna("Cert") + ")",
        ok_df["public_key_type"].fillna("Unknown")
        + " ("
        + ok_df["tls_version"].fillna("TLS")
        + ")",
    )

    latency_by_algorithm: Dict[str, Dict[str, float]] = {}
    for algo, grp in ok_df.groupby("crypto_profile"):
        vals = grp["handshake_ms"].dropna().to_numpy(dtype=float)
        if len(vals) > 0:
            latency_by_algorithm[str(algo)] = {
                "count": int(len(vals)),
                "mean_ms": round(float(np.mean(vals)), 2),
                "median_ms": round(float(np.median(vals)), 2),
                "p95_ms": round(float(np.percentile(vals, 95)), 2),
            }

    # Correlação de Pearson entre latência e score de risco
    latency_risk_correlation: Optional[float] = None
    valid_corr = ok_df[["handshake_ms", "risk_score"]].dropna()
    if len(valid_corr) >= 3 and valid_corr["handshake_ms"].nunique() > 1 and valid_corr["risk_score"].nunique() > 1:
        corr_val = float(valid_corr["handshake_ms"].corr(valid_corr["risk_score"]))
        if not np.isnan(corr_val):
            latency_risk_correlation = round(corr_val, 3)

    # Ranking de Exposição HNDL ordenado por criticidade
    hndl_ranking = ok_df.sort_values(
        by=["risk_score", "handshake_ms"],
        ascending=[False, False],
    )[
        [
            "domain",
            "risk_score",
            "risk_level",
            "hndl_exposure",
            "tls_version",
            "key_exchange_group",
            "public_key_type",
            "public_key_bits",
            "handshake_ms",
            "nist_recommendation",
        ]
    ].reset_index(drop=True)

    return {
        "total_audited": total_audited,
        "successful_scans": successful_scans,
        "failed_scans": failed_scans,
        "vulnerable_shor_pct": vulnerable_shor_pct,
        "pqc_ready_pct": pqc_ready_pct,
        "cert_classical_pct": cert_classical_pct,
        "mean_risk_score": mean_risk,
        "median_risk_score": median_risk,
        "std_risk_score": std_risk,
        "mean_handshake_ms": mean_ms,
        "median_handshake_ms": median_ms,
        "public_key_distribution_pct": public_key_distribution_pct,
        "risk_level_distribution": risk_level_distribution,
        "latency_by_algorithm": latency_by_algorithm,
        "latency_risk_correlation": latency_risk_correlation,
        "hndl_ranking": hndl_ranking,
    }
