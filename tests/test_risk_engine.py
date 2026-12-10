"""Testes unitários para o motor de risco pós-quântico (src/risk_engine.py)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.risk_engine import (
    SURFACE_TIER_EDGE,
    SURFACE_TIER_SUBDOMAIN,
    analyze_results,
    classify_surface_tier,
    compare_surface_exposure,
    compute_summary_metrics,
    evaluate_record,
)


def _make_scan_record(**overrides: Any) -> Dict[str, Any]:
    """Cria um registro padrão de scan TLS válido permitindo sobrescrever campos."""
    base: Dict[str, Any] = {
        "domain": "example.com",
        "status": "success",
        "error_message": "",
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "key_exchange_group": "X25519",
        "cert_sig_algorithm": "ecdsa-with-SHA256",
        "public_key_type": "ECDSA",
        "public_key_bits": 256,
        "handshake_ms": 42.5,
        "cert_days_remaining": 120,
    }
    base.update(overrides)
    return base


def test_rsa_2048_tls12_is_critical_risk() -> None:
    """Certificado RSA-2048 em TLS 1.2 clássico deve receber score crítico (80–100)."""
    record = _make_scan_record(
        domain="legacy-bank.com.br",
        tls_version="TLSv1.2",
        cipher_suite="ECDHE-RSA-AES256-GCM-SHA384",
        key_exchange_group="ECDHE (Clássico)",
        cert_sig_algorithm="sha256WithRSAEncryption",
        public_key_type="RSA",
        public_key_bits=2048,
    )

    result = evaluate_record(record)

    assert 80 <= result["risk_score"] <= 100
    assert result["risk_level"] == "Crítico"
    assert result["hndl_exposure"] == "Crítica"
    assert result["shor_vulnerable"] is True
    assert result["pqc_ready"] is False
    assert "ML-KEM-768" in result["nist_recommendation"]
    assert "ML-DSA-65" in result["nist_recommendation"]


def test_rsa_2048_tls13_classical_is_critical_risk() -> None:
    """Certificado RSA-2048 sem PQC mesmo em TLS 1.3 deve permanecer na faixa crítica (80–100)."""
    record = _make_scan_record(
        domain="portal-rsa2048.gov.br",
        tls_version="TLSv1.3",
        key_exchange_group="X25519",
        cert_sig_algorithm="sha256WithRSAEncryption",
        public_key_type="RSA",
        public_key_bits=2048,
    )

    result = evaluate_record(record)

    assert 80 <= result["risk_score"] <= 100
    assert result["risk_level"] == "Crítico"
    assert result["shor_vulnerable"] is True


def test_ecdsa_p256_tls13_classical_is_high_risk() -> None:
    """TLS 1.3 com troca clássica (X25519/P-256) e certificado ECDSA-256 deve ser Risco Alto (50–79)."""
    record = _make_scan_record(
        domain="modern-classical.com",
        tls_version="TLSv1.3",
        key_exchange_group="P-256 (secp256r1)",
        cert_sig_algorithm="ecdsa-with-SHA256",
        public_key_type="ECDSA",
        public_key_bits=256,
    )

    result = evaluate_record(record)

    assert 50 <= result["risk_score"] <= 79
    assert result["risk_level"] == "Alto"
    assert result["hndl_exposure"] == "Alta"
    assert result["shor_vulnerable"] is True
    assert result["pqc_ready"] is False
    assert "ML-KEM-768" in result["nist_recommendation"]


def test_unexposed_key_exchange_never_causes_pqc_false_positive() -> None:
    """Se o cliente TLS não expor o KeyShare, nunca deve marcar o alvo como PQC."""
    record = _make_scan_record(
        domain="opaque-tls13.example.org",
        tls_version="TLSv1.3",
        key_exchange_group="Clássico / Não exposto pelo cliente TLS",
        public_key_type="ECDSA",
        public_key_bits=256,
    )

    result = evaluate_record(record)

    assert 50 <= result["risk_score"] <= 79
    assert result["risk_level"] == "Alto"
    assert result["pqc_ready"] is False
    assert result["shor_vulnerable"] is True


@pytest.mark.parametrize(
    "pqc_group",
    ["X25519MLKEM768", "SecP256r1MLKEM768", "X25519Kyber768Draft00"],
)
def test_hybrid_mlkem_connection_is_pqc_ready(pqc_group: str) -> None:
    """Conexões híbridas pós-quânticas (ML-KEM / Kyber) devem pontuar entre 0 e 20."""
    record = _make_scan_record(
        domain="pqc-ready.cloudflare.com",
        tls_version="TLSv1.3",
        key_exchange_group=pqc_group,
        public_key_type="ECDSA",
        public_key_bits=256,
    )

    result = evaluate_record(record)

    assert 0 <= result["risk_score"] <= 20
    assert result["risk_level"] == "Pronto / Híbrido PQC"
    assert result["hndl_exposure"] == "Baixa (Mitigada)"
    assert result["shor_vulnerable"] is False
    assert result["pqc_ready"] is True
    assert "ML-DSA-65" in result["nist_recommendation"]


def test_full_pqc_kem_and_certificate_gets_lowest_score() -> None:
    """Combinação de KEM ML-KEM com certificado ML-DSA deve receber pontuação mínima."""
    record = _make_scan_record(
        domain="future-nist.gov",
        tls_version="TLSv1.3",
        key_exchange_group="MLKEM768",
        public_key_type="ML-DSA-65",
        cert_sig_algorithm="ML-DSA-65",
        public_key_bits=1952,
    )

    result = evaluate_record(record)

    assert 0 <= result["risk_score"] <= 10
    assert result["pqc_ready"] is True


def test_aggregate_metrics_and_error_handling() -> None:
    """Valida métricas agregadas (média, mediana, distribuição de chaves e tratamento de erro)."""
    records: List[Dict[str, Any]] = [
        _make_scan_record(
            domain="a.com",
            tls_version="TLSv1.2",
            public_key_type="RSA",
            public_key_bits=2048,
            handshake_ms=90.0,
        ),
        _make_scan_record(
            domain="b.com",
            tls_version="TLSv1.3",
            key_exchange_group="X25519",
            public_key_type="ECDSA",
            public_key_bits=256,
            handshake_ms=40.0,
        ),
        _make_scan_record(
            domain="c.com",
            tls_version="TLSv1.3",
            key_exchange_group="X25519MLKEM768",
            public_key_type="ECDSA",
            public_key_bits=256,
            handshake_ms=30.0,
        ),
        {
            "domain": "offline.invalid",
            "status": "error",
            "error_message": "Falha na resolução DNS",
            "tls_version": None,
            "cipher_suite": None,
            "key_exchange_group": None,
            "cert_sig_algorithm": None,
            "public_key_type": None,
            "public_key_bits": None,
            "handshake_ms": None,
            "cert_days_remaining": None,
        },
    ]

    df = analyze_results(records)
    summary = compute_summary_metrics(df)

    assert summary["total_audited"] == 4
    assert summary["successful_scans"] == 3
    assert summary["failed_scans"] == 1
    assert summary["vulnerable_shor_pct"] == pytest.approx(66.7, abs=0.2)
    assert summary["pqc_ready_pct"] == pytest.approx(33.3, abs=0.2)
    assert summary["median_handshake_ms"] == pytest.approx(40.0)
    assert summary["public_key_distribution_pct"]["ECDSA"] == pytest.approx(66.67, abs=0.1)
    assert summary["public_key_distribution_pct"]["RSA"] == pytest.approx(33.33, abs=0.1)
    assert len(summary["hndl_ranking"]) == 3
    assert summary["hndl_ranking"].iloc[0]["domain"] == "a.com"


def test_surface_tier_classification_and_comparison() -> None:
    """Valida classificação de Borda vs. Subdomínio e o comparativo Ilusão de Borda."""
    assert classify_surface_tier("bb.com.br") == SURFACE_TIER_EDGE
    assert classify_surface_tier("www.bb.com.br") == SURFACE_TIER_EDGE
    assert classify_surface_tier("vpn.bb.com.br") == SURFACE_TIER_SUBDOMAIN
    assert classify_surface_tier("usp.br", root_domain="usp.br") == SURFACE_TIER_EDGE
    assert classify_surface_tier("mail.usp.br", root_domain="usp.br") == SURFACE_TIER_SUBDOMAIN

    records = [
        _make_scan_record(
            domain="bb.com.br",
            tls_version="TLSv1.3",
            key_exchange_group="X25519MLKEM768",
            handshake_ms=30.0,
        ),
        _make_scan_record(
            domain="vpn.bb.com.br",
            tls_version="TLSv1.2",
            key_exchange_group="ECDHE (Clássico)",
            public_key_type="RSA",
            public_key_bits=2048,
            handshake_ms=80.0,
        ),
        _make_scan_record(
            domain="mail.bb.com.br",
            tls_version="TLSv1.3",
            key_exchange_group="X25519",
            public_key_type="ECDSA",
            public_key_bits=256,
            handshake_ms=50.0,
        ),
    ]

    df = analyze_results(records, root_domain="bb.com.br")
    comp = compare_surface_exposure(df)

    assert len(comp) == 2
    edge_row = comp[comp["surface_tier"] == SURFACE_TIER_EDGE].iloc[0]
    sub_row = comp[comp["surface_tier"] == SURFACE_TIER_SUBDOMAIN].iloc[0]

    assert edge_row["targets_count"] == 1
    assert edge_row["pqc_adoption_pct"] == pytest.approx(100.0)
    assert edge_row["mean_risk_score"] <= 20.0

    assert sub_row["targets_count"] == 2
    assert sub_row["pqc_adoption_pct"] == pytest.approx(0.0)
    assert sub_row["mean_risk_score"] >= 70.0
    assert sub_row["median_handshake_ms"] == pytest.approx(65.0)
