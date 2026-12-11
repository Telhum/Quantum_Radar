"""Interface Streamlit/Plotly estilo IntelBase (Obsidian & Zinc) para auditoria TLS PQC e superfície crt.sh."""

from __future__ import annotations

import html
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.risk_engine import (
    SURFACE_TIER_EDGE,
    SURFACE_TIER_SUBDOMAIN,
    analyze_results,
    compare_surface_exposure,
    compute_summary_metrics,
)
from src.scanner import load_targets, normalize_domain, scan_batch
from src.subdomain_discovery import discover_subdomains, normalize_root_domain

TARGETS_FILE = PROJECT_ROOT / "data" / "targets.txt"

# Paleta Unificada IntelBase (Obsidian & Zinc)
COLORS = {
    "bg": "#09090B",
    "sidebar": "#0C0C0E",
    "card": "#111114",
    "pill": "#18181B",
    "grid": "#1F1F23",
    "border": "#27272A",
    "border_hover": "#3F3F46",
    "text": "#FAFAFA",
    "secondary": "#A1A1AA",
    "muted": "#71717A",
    "safe": "#34D399",
    "safe_solid": "#10B981",
    "warn": "#FBBF24",
    "warn_solid": "#F59E0B",
    "crit": "#F87171",
    "crit_solid": "#EF4444",
    "accent": "#3B82F6",
    "accent_light": "#60A5FA",
}

RISK_COLOR_MAP = {
    "Pronto / Híbrido PQC": COLORS["safe"],
    "Alto": COLORS["warn"],
    "Crítico": COLORS["crit"],
    "Erro": COLORS["muted"],
}


def inject_intelbase_theme() -> None:
    """Aplica o Design System unificado Obsidian & Zinc inspirado em plataformas de inteligência."""
    st.markdown(
        """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600;700&display=swap');

html, body, [data-testid="stAppViewContainer"], .stApp {
    background-color: #09090B !important;
    color: #FAFAFA !important;
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
}

#MainMenu { visibility: hidden !important; display: none !important; }
footer { visibility: hidden !important; display: none !important; }
[data-testid="stDecoration"] { display: none !important; }
[data-testid="stStatusWidget"] { visibility: hidden; }

[data-testid="stHeader"] {
    background-color: rgba(9, 9, 11, 0.85) !important;
    backdrop-filter: blur(8px);
    border-bottom: 1px solid #1F1F23;
    height: 2.5rem;
}

[data-testid="stSidebar"] {
    background-color: #0C0C0E !important;
    border-right: 1px solid #27272A !important;
}

[data-testid="stSidebar"] * {
    color: #FAFAFA;
}

[data-testid="stSidebar"] .stCaption p,
[data-testid="stSidebar"] label p {
    color: #A1A1AA !important;
}

.block-container {
    padding-top: 1.4rem !important;
    padding-bottom: 2.4rem !important;
    max-width: 1440px !important;
}

.mono {
    font-family: 'JetBrains Mono', monospace !important;
    font-variant-numeric: tabular-nums;
}

/* 1. Top Target / Entity Header Bar */
.ib-entity-bar {
    background: #111114;
    border: 1px solid #27272A;
    border-radius: 8px;
    padding: 14px 18px;
    margin-bottom: 16px;
    transition: border-color 0.15s ease;
}
.ib-entity-bar:hover {
    border-color: #3F3F46;
}
.ib-entity-top {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 12px;
    padding-bottom: 11px;
    border-bottom: 1px solid #1F1F23;
}
.ib-brand-kicker {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.68rem;
    text-transform: uppercase;
    letter-spacing: 0.10em;
    color: #71717A;
    display: block;
    margin-bottom: 2px;
}
.ib-entity-title {
    font-size: 1.28rem;
    font-weight: 600;
    letter-spacing: -0.02em;
    color: #FAFAFA;
    margin: 0;
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
}
.ib-entity-meta-row {
    display: flex;
    flex-wrap: wrap;
    gap: 22px;
    padding-top: 10px;
    align-items: center;
}
.ib-meta-item {
    display: flex;
    align-items: center;
    gap: 7px;
    font-size: 0.76rem;
}
.ib-meta-label {
    color: #71717A;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    font-size: 0.68rem;
    font-weight: 600;
}
.ib-meta-val {
    font-family: 'JetBrains Mono', monospace;
    font-variant-numeric: tabular-nums;
    color: #FAFAFA;
    font-size: 0.77rem;
}

/* Semantic Status Badges */
.ib-badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 10px;
    border-radius: 9999px;
    font-family: 'JetBrains Mono', monospace;
    font-variant-numeric: tabular-nums;
    font-size: 0.71rem;
    font-weight: 600;
    letter-spacing: 0.02em;
    white-space: nowrap;
}
.ib-badge-safe {
    background: rgba(16, 185, 129, 0.10);
    border: 1px solid rgba(16, 185, 129, 0.28);
    color: #34D399;
}
.ib-badge-warn {
    background: rgba(245, 158, 11, 0.10);
    border: 1px solid rgba(245, 158, 11, 0.28);
    color: #FBBF24;
}
.ib-badge-crit {
    background: rgba(239, 68, 68, 0.10);
    border: 1px solid rgba(239, 68, 68, 0.28);
    color: #F87171;
}
.ib-badge-info {
    background: rgba(59, 130, 246, 0.10);
    border: 1px solid rgba(59, 130, 246, 0.28);
    color: #60A5FA;
}
.ib-badge-neutral {
    background: #18181B;
    border: 1px solid #27272A;
    color: #A1A1AA;
}
.ib-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: currentColor;
    display: inline-block;
}

/* KPI Strip Cards */
.ib-kpi {
    background: #111114;
    border: 1px solid #27272A;
    border-radius: 8px;
    padding: 13px 15px;
    height: 100%;
    transition: border-color 0.15s ease;
}
.ib-kpi:hover {
    border-color: #3F3F46;
}
.ib-kpi-label {
    font-size: 0.69rem;
    text-transform: uppercase;
    letter-spacing: 0.07em;
    color: #A1A1AA;
    font-weight: 600;
    margin-bottom: 6px;
}
.ib-kpi-value {
    font-family: 'JetBrains Mono', monospace;
    font-variant-numeric: tabular-nums;
    font-size: 1.55rem;
    font-weight: 600;
    color: #FAFAFA;
    line-height: 1.15;
    margin-bottom: 4px;
}
.ib-kpi-sub {
    font-family: 'JetBrains Mono', monospace;
    font-variant-numeric: tabular-nums;
    font-size: 0.72rem;
    color: #71717A;
}

/* 2. Assessment & Why This Score Cards */
.ib-assess-card {
    background: #111114;
    border: 1px solid #27272A;
    border-radius: 8px;
    padding: 16px 18px;
    height: 100%;
    transition: border-color 0.15s ease;
}
.ib-assess-card:hover {
    border-color: #3F3F46;
}
.ib-assess-head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 10px;
    margin-bottom: 8px;
}
.ib-assess-title {
    font-size: 0.74rem;
    text-transform: uppercase;
    letter-spacing: 0.07em;
    color: #A1A1AA;
    font-weight: 600;
}
.ib-assess-score-row {
    display: flex;
    align-items: baseline;
    gap: 8px;
    margin-bottom: 10px;
}
.ib-assess-score {
    font-family: 'JetBrains Mono', monospace;
    font-variant-numeric: tabular-nums;
    font-size: 1.75rem;
    font-weight: 700;
    color: #FAFAFA;
    line-height: 1.05;
}
.ib-assess-denom {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.82rem;
    color: #71717A;
}
.ib-bar-track {
    width: 100%;
    height: 3px;
    background: #1F1F23;
    border-radius: 2px;
    overflow: hidden;
    margin-bottom: 12px;
}
.ib-bar-fill {
    height: 100%;
    border-radius: 2px;
}
.ib-why-header {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.67rem;
    text-transform: uppercase;
    letter-spacing: 0.09em;
    color: #71717A;
    margin-bottom: 8px;
    padding-top: 8px;
    border-top: 1px solid #1F1F23;
}
.ib-factor-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
}
.ib-factor-row {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 0.78rem;
    color: #A1A1AA;
    line-height: 1.35;
}
.ib-delta {
    font-family: 'JetBrains Mono', monospace;
    font-variant-numeric: tabular-nums;
    font-size: 0.71rem;
    font-weight: 600;
    padding: 1px 6px;
    border-radius: 4px;
    min-width: 42px;
    text-align: center;
    flex-shrink: 0;
}
.ib-delta-pos {
    background: rgba(16, 185, 129, 0.10);
    border: 1px solid rgba(16, 185, 129, 0.28);
    color: #34D399;
}
.ib-delta-neg {
    background: rgba(239, 68, 68, 0.10);
    border: 1px solid rgba(239, 68, 68, 0.28);
    color: #F87171;
}
.ib-delta-warn {
    background: rgba(245, 158, 11, 0.10);
    border: 1px solid rgba(245, 158, 11, 0.28);
    color: #FBBF24;
}
.ib-delta-info {
    background: rgba(59, 130, 246, 0.10);
    border: 1px solid rgba(59, 130, 246, 0.28);
    color: #60A5FA;
}

/* 3. Timeline / Audit Log */
.ib-panel {
    background: #111114;
    border: 1px solid #27272A;
    border-radius: 8px;
    padding: 15px 18px;
    margin-bottom: 14px;
    transition: border-color 0.15s ease;
}
.ib-panel:hover {
    border-color: #3F3F46;
}
.ib-section-title {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.72rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: #A1A1AA;
    margin-bottom: 10px;
    display: flex;
    align-items: center;
    justify-content: space-between;
}
.ib-log-list {
    display: flex;
    flex-direction: column;
}
.ib-log-row {
    display: grid;
    grid-template-columns: 128px 118px 1fr;
    gap: 12px;
    align-items: baseline;
    padding: 9px 4px;
    border-bottom: 1px solid #1F1F23;
    font-size: 0.81rem;
}
.ib-log-row:last-child {
    border-bottom: none;
    padding-bottom: 2px;
}
.ib-log-ts {
    font-family: 'JetBrains Mono', monospace;
    font-variant-numeric: tabular-nums;
    font-size: 0.73rem;
    color: #71717A;
    white-space: nowrap;
}
.ib-log-title {
    color: #FAFAFA;
    font-weight: 500;
    margin-right: 6px;
}
.ib-log-detail {
    color: #A1A1AA;
    font-size: 0.79rem;
}

/* 4. Entity / Protocol / Vector Pills */
.ib-pill-wrap {
    display: flex;
    flex-wrap: wrap;
    gap: 7px;
    align-items: center;
}
.ib-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 9999px;
    background: #18181B;
    border: 1px solid #27272A;
    font-family: 'JetBrains Mono', monospace;
    font-variant-numeric: tabular-nums;
    font-size: 0.73rem;
    color: #FAFAFA;
    transition: border-color 0.15s ease;
}
.ib-pill:hover {
    border-color: #3F3F46;
}
.ib-pill-count {
    color: #71717A;
    font-size: 0.69rem;
}

/* Chart Card Wrapper */
div[data-testid="stPlotlyChart"] {
    background: #111114;
    border: 1px solid #27272A;
    border-radius: 8px;
    padding: 8px 10px 4px 10px;
    transition: border-color 0.15s ease;
}
div[data-testid="stPlotlyChart"]:hover {
    border-color: #3F3F46;
}

/* Streamlit Buttons & Inputs */
.stButton > button[kind="primary"] {
    background-color: #3B82F6 !important;
    color: #FAFAFA !important;
    font-weight: 600 !important;
    border: 1px solid #3B82F6 !important;
    border-radius: 6px !important;
    font-size: 0.82rem !important;
    transition: all 0.15s ease !important;
}
.stButton > button[kind="primary"]:hover {
    background-color: #2563EB !important;
    border-color: #60A5FA !important;
}
.stButton > button[kind="secondary"],
.stDownloadButton > button,
.stFormSubmitButton > button {
    background-color: #111114 !important;
    color: #FAFAFA !important;
    border: 1px solid #27272A !important;
    border-radius: 6px !important;
    font-weight: 500 !important;
    font-size: 0.81rem !important;
    transition: border-color 0.15s ease !important;
}
.stButton > button[kind="secondary"]:hover,
.stDownloadButton > button:hover,
.stFormSubmitButton > button:hover {
    border-color: #3F3F46 !important;
    background-color: #18181B !important;
}

/* Minimal Hairline Tabs */
.stTabs [data-baseweb="tab-list"] {
    gap: 6px;
    border-bottom: 1px solid #27272A;
}
.stTabs [data-baseweb="tab"] {
    background: transparent;
    padding: 8px 14px;
    color: #71717A;
    font-weight: 500;
    font-size: 0.84rem;
}
.stTabs [aria-selected="true"] {
    color: #FAFAFA !important;
    border-bottom: 2px solid #3B82F6 !important;
}

@media (max-width: 768px) {
    .ib-log-row {
        grid-template-columns: 1fr;
        gap: 4px;
    }
}
</style>
""",
        unsafe_allow_html=True,
    )


def get_demo_surface_dataset() -> List[Dict[str, Any]]:
    """Dataset demonstrativo ilustrando o contraste Borda CDN vs. Subdomínios Expostos."""
    return [
        {
            "domain": "banco-exemplo.com.br",
            "resolved_ip": "104.18.29.245",
            "status": "success",
            "error_message": "",
            "tls_version": "TLSv1.3",
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "key_exchange_group": "X25519MLKEM768",
            "key_exchange_source": "TLS 1.3 HRR KeyShare (RFC 8446)",
            "cert_sig_algorithm": "ecdsa-with-SHA256",
            "cert_issuer": "Google Trust Services",
            "public_key_type": "ECDSA",
            "public_key_bits": 256,
            "handshake_ms": 29.4,
            "cert_days_remaining": 64,
        },
        {
            "domain": "www.banco-exemplo.com.br",
            "resolved_ip": "104.18.29.245",
            "status": "success",
            "error_message": "",
            "tls_version": "TLSv1.3",
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "key_exchange_group": "X25519MLKEM768",
            "key_exchange_source": "TLS 1.3 HRR KeyShare (RFC 8446)",
            "cert_sig_algorithm": "sha256WithRSAEncryption",
            "cert_issuer": "DigiCert",
            "public_key_type": "RSA",
            "public_key_bits": 2048,
            "handshake_ms": 32.1,
            "cert_days_remaining": 82,
        },
        {
            "domain": "api.banco-exemplo.com.br",
            "resolved_ip": "177.54.120.14",
            "status": "success",
            "error_message": "",
            "tls_version": "TLSv1.3",
            "cipher_suite": "TLS_AES_128_GCM_SHA256",
            "key_exchange_group": "X25519",
            "key_exchange_source": "TLS 1.3 HRR KeyShare (RFC 8446)",
            "cert_sig_algorithm": "ecdsa-with-SHA256",
            "cert_issuer": "DigiCert",
            "public_key_type": "ECDSA",
            "public_key_bits": 256,
            "handshake_ms": 48.2,
            "cert_days_remaining": 115,
        },
        {
            "domain": "auth.banco-exemplo.com.br",
            "resolved_ip": "177.54.120.18",
            "status": "success",
            "error_message": "",
            "tls_version": "TLSv1.3",
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "key_exchange_group": "P-256 (secp256r1)",
            "key_exchange_source": "TLS 1.3 HRR KeyShare (RFC 8446)",
            "cert_sig_algorithm": "sha256WithRSAEncryption",
            "cert_issuer": "GlobalSign",
            "public_key_type": "RSA",
            "public_key_bits": 2048,
            "handshake_ms": 54.0,
            "cert_days_remaining": 91,
        },
        {
            "domain": "vpn.banco-exemplo.com.br",
            "resolved_ip": "200.155.44.8",
            "status": "success",
            "error_message": "",
            "tls_version": "TLSv1.2",
            "cipher_suite": "ECDHE-RSA-AES256-GCM-SHA384",
            "key_exchange_group": "ECDHE (Clássico)",
            "key_exchange_source": "Inferido da Cipher Suite TLS 1.2",
            "cert_sig_algorithm": "sha256WithRSAEncryption",
            "cert_issuer": "Sectigo",
            "public_key_type": "RSA",
            "public_key_bits": 2048,
            "handshake_ms": 79.6,
            "cert_days_remaining": 45,
        },
        {
            "domain": "mail.banco-exemplo.com.br",
            "resolved_ip": "200.155.44.12",
            "status": "success",
            "error_message": "",
            "tls_version": "TLSv1.2",
            "cipher_suite": "ECDHE-RSA-AES128-GCM-SHA256",
            "key_exchange_group": "ECDHE (Clássico)",
            "key_exchange_source": "Inferido da Cipher Suite TLS 1.2",
            "cert_sig_algorithm": "sha256WithRSAEncryption",
            "cert_issuer": "Sectigo",
            "public_key_type": "RSA",
            "public_key_bits": 2048,
            "handshake_ms": 88.3,
            "cert_days_remaining": 130,
        },
        {
            "domain": "hml.banco-exemplo.com.br",
            "resolved_ip": "200.155.44.21",
            "status": "success",
            "error_message": "",
            "tls_version": "TLSv1.2",
            "cipher_suite": "ECDHE-RSA-AES256-GCM-SHA384",
            "key_exchange_group": "ECDHE (Clássico)",
            "key_exchange_source": "Inferido da Cipher Suite TLS 1.2",
            "cert_sig_algorithm": "sha256WithRSAEncryption",
            "cert_issuer": "Let's Encrypt",
            "public_key_type": "RSA",
            "public_key_bits": 2048,
            "handshake_ms": 67.5,
            "cert_days_remaining": 22,
        },
        {
            "domain": "portal.banco-exemplo.com.br",
            "resolved_ip": "104.18.29.245",
            "status": "success",
            "error_message": "",
            "tls_version": "TLSv1.3",
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "key_exchange_group": "X25519MLKEM768",
            "key_exchange_source": "TLS 1.3 HRR KeyShare (RFC 8446)",
            "cert_sig_algorithm": "ecdsa-with-SHA256",
            "cert_issuer": "Google Trust Services",
            "public_key_type": "ECDSA",
            "public_key_bits": 256,
            "handshake_ms": 34.8,
            "cert_days_remaining": 70,
        },
    ]


def _badge_html(label: str, tone: str = "info", dot: bool = True) -> str:
    cls = f"ib-badge ib-badge-{tone}"
    dot_el = '<span class="ib-dot"></span>' if dot else ""
    return f'<span class="{cls}">{dot_el}{html.escape(label)}</span>'


def render_kpi_card(label: str, value: str, subtitle: str) -> None:
    """Renderiza card KPI minimalista Obsidian."""
    st.markdown(
        f'<div class="ib-kpi">'
        f'<div class="ib-kpi-label">{html.escape(label)}</div>'
        f'<div class="ib-kpi-value">{html.escape(value)}</div>'
        f'<div class="ib-kpi-sub">{html.escape(subtitle)}</div>'
        f"</div>",
        unsafe_allow_html=True,
    )


def render_assessment_card(
    title: str,
    score: int,
    badge_text: str,
    tone: str,
    factors: List[Tuple[str, str, str]],
) -> None:
    """Renderiza card estilo IntelBase 'Assessment & Why This Score'."""
    bar_color = (
        COLORS["safe_solid"]
        if tone == "safe"
        else COLORS["warn_solid"]
        if tone == "warn"
        else COLORS["crit_solid"]
        if tone == "crit"
        else COLORS["accent"]
    )
    clamped = max(0, min(100, int(score)))
    rows_html = "".join(
        f'<div class="ib-factor-row">'
        f'<span class="ib-delta ib-delta-{d_tone}">{html.escape(delta)}</span>'
        f"<span>{desc_html}</span>"
        f"</div>"
        for delta, d_tone, desc_html in factors
    )
    st.markdown(
        f'<div class="ib-assess-card">'
        f'<div class="ib-assess-head">'
        f'<span class="ib-assess-title">{html.escape(title)}</span>'
        f"{_badge_html(badge_text, tone=tone)}"
        f"</div>"
        f'<div class="ib-assess-score-row">'
        f'<span class="ib-assess-score">{clamped}</span>'
        f'<span class="ib-assess-denom">/ 100</span>'
        f"</div>"
        f'<div class="ib-bar-track"><div class="ib-bar-fill" style="width:{clamped}%;background:{bar_color};"></div></div>'
        f'<div class="ib-why-header">Why this score · Breakdown</div>'
        f'<div class="ib-factor-list">{rows_html}</div>'
        f"</div>",
        unsafe_allow_html=True,
    )


def render_audit_timeline(title: str, subtitle: str, events: List[Tuple[str, str, str, str, str]]) -> None:
    """Renderiza linhas estruturadas de log de inteligência (timestamp, badge, título, detalhe)."""
    rows = "".join(
        f'<div class="ib-log-row">'
        f'<span class="ib-log-ts">{html.escape(ts)}</span>'
        f'<span>{_badge_html(cat, tone=tone, dot=False)}</span>'
        f'<div><span class="ib-log-title">{html.escape(ev_title)}</span>'
        f'<span class="ib-log-detail">{detail_html}</span></div>'
        f"</div>"
        for ts, cat, tone, ev_title, detail_html in events
    )
    st.markdown(
        f'<div class="ib-panel">'
        f'<div class="ib-section-title"><span>{html.escape(title)}</span>'
        f'<span style="color:#71717A;font-size:0.68rem;">{html.escape(subtitle)}</span></div>'
        f'<div class="ib-log-list">{rows}</div>'
        f"</div>",
        unsafe_allow_html=True,
    )


def apply_plotly_obsidian_layout(fig: go.Figure, height: int = 340) -> go.Figure:
    """Padroniza gráficos Plotly 100% transparentes com grade #1F1F23 e tooltips #18181B."""
    fig.update_layout(
        template="plotly_dark",
        height=height,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Inter, sans-serif", color=COLORS["secondary"], size=11.5),
        margin=dict(l=16, r=20, t=42, b=22),
        title_font=dict(family="Inter, sans-serif", size=13, color=COLORS["text"]),
        hoverlabel=dict(
            bgcolor="#18181B",
            bordercolor="#27272A",
            font=dict(family="JetBrains Mono, monospace", size=11.5, color="#FAFAFA"),
        ),
        legend=dict(
            bgcolor="rgba(0,0,0,0)",
            orientation="h",
            yanchor="bottom",
            y=1.02,
            xanchor="right",
            x=1.0,
            font=dict(size=11, color=COLORS["secondary"]),
        ),
    )
    fig.update_xaxes(
        showgrid=False,
        zeroline=False,
        linecolor="#27272A",
        tickfont=dict(family="JetBrains Mono, monospace", color=COLORS["secondary"], size=10.5),
    )
    fig.update_yaxes(
        showgrid=True,
        gridcolor=COLORS["grid"],
        zeroline=False,
        linecolor="#27272A",
        tickfont=dict(family="JetBrains Mono, monospace", color=COLORS["secondary"], size=10.5),
    )
    return fig


def build_edge_illusion_chart(surface_df: pd.DataFrame) -> go.Figure:
    """Gráfico de barras agrupadas: Ilusão de Borda (Borda CDN vs. Subdomínios Expostos)."""
    fig = go.Figure()

    if surface_df.empty:
        fig.add_annotation(
            text="Sem dados suficientes para comparar Borda vs. Subdomínios",
            showarrow=False,
            font=dict(color=COLORS["muted"], size=12),
        )
        return apply_plotly_obsidian_layout(fig, height=340)

    short_labels = [
        "Borda / CDN" if t == SURFACE_TIER_EDGE else "Subdomínios Expostos"
        for t in surface_df["surface_tier"]
    ]
    counts = surface_df["targets_count"].tolist()
    x_labels = [f"{lbl} (n={n})" for lbl, n in zip(short_labels, counts)]

    fig.add_trace(
        go.Bar(
            name="Adoção ML-KEM (%)",
            x=x_labels,
            y=surface_df["pqc_adoption_pct"],
            marker_color=COLORS["safe_solid"],
            marker_line_width=0,
            text=[f"{v:.1f}%" for v in surface_df["pqc_adoption_pct"]],
            textposition="outside",
            textfont=dict(family="JetBrains Mono, monospace", size=11, color=COLORS["safe"]),
            hovertemplate="<b>%{x}</b><br>Adoção PQC (ML-KEM): <b>%{y:.1f}%</b><extra></extra>",
        )
    )
    fig.add_trace(
        go.Bar(
            name="Risco Médio HNDL (0–100)",
            x=x_labels,
            y=surface_df["mean_risk_score"],
            marker_color=COLORS["crit_solid"],
            marker_line_width=0,
            text=[f"{v:.1f}" for v in surface_df["mean_risk_score"]],
            textposition="outside",
            textfont=dict(family="JetBrains Mono, monospace", size=11, color=COLORS["crit"]),
            hovertemplate="<b>%{x}</b><br>Risco Médio HNDL: <b>%{y:.1f}</b><extra></extra>",
        )
    )

    fig.update_layout(
        title="Ilusão de Borda: Adoção ML-KEM vs. Risco HNDL por Camada",
        barmode="group",
        bargap=0.36,
        bargroupgap=0.14,
    )
    fig = apply_plotly_obsidian_layout(fig, height=350)
    fig.update_yaxes(range=[0, 118], title_text="Escala (% / Score)")
    return fig


def build_key_distribution_chart(ok_df: pd.DataFrame) -> go.Figure:
    """Gráfico de rosca minimalista da distribuição de algoritmos assimétricos X.509."""
    counts = ok_df["public_key_type"].fillna("Desconhecido").value_counts().reset_index()
    counts.columns = ["Algoritmo", "Total"]

    palette = {
        "RSA": COLORS["crit_solid"],
        "ECDSA": COLORS["accent"],
        "Ed25519": COLORS["safe_solid"],
        "Ed448": COLORS["warn_solid"],
        "DSA": COLORS["muted"],
    }
    colors = [palette.get(a, COLORS["muted"]) for a in counts["Algoritmo"]]

    fig = go.Figure(
        data=[
            go.Pie(
                labels=counts["Algoritmo"],
                values=counts["Total"],
                hole=0.66,
                marker=dict(colors=colors, line=dict(color=COLORS["card"], width=2)),
                textinfo="label+percent",
                textfont=dict(family="JetBrains Mono, monospace", size=11, color=COLORS["text"]),
                hovertemplate="<b>%{label}</b><br>Endpoints: %{value} (%{percent})<extra></extra>",
            )
        ]
    )
    fig.update_layout(
        title="Certificados X.509 · Algoritmos de Chave Pública",
        annotations=[
            dict(
                text=f"<b>{len(ok_df)}</b><br><span style='font-size:10px;color:#A1A1AA'>endpoints</span>",
                x=0.5,
                y=0.5,
                font=dict(family="JetBrains Mono, monospace", size=17, color=COLORS["text"]),
                showarrow=False,
            )
        ],
    )
    return apply_plotly_obsidian_layout(fig, height=350)


def build_hndl_ranking_chart(hndl_df: pd.DataFrame, show_all: bool = False) -> go.Figure:
    """Ranking horizontal de exposição HNDL."""
    subset = hndl_df if show_all else hndl_df.head(15)
    top_df = subset.iloc[::-1]
    title = (
        f"Exposição HNDL · Superfície Completa (n={len(top_df)})"
        if show_all
        else f"Ranking Prioritário de Exposição HNDL (Top {len(top_df)} / {len(hndl_df)})"
    )

    fig = px.bar(
        top_df,
        x="risk_score",
        y="domain",
        orientation="h",
        color="risk_level",
        color_discrete_map=RISK_COLOR_MAP,
        text="risk_score",
        custom_data=["tls_version", "key_exchange_group", "public_key_type", "public_key_bits", "hndl_exposure"],
        title=title,
        labels={"risk_score": "Score de Exposição PQC (0–100)", "domain": "", "risk_level": ""},
    )
    fig.update_traces(
        textposition="outside",
        textfont=dict(family="JetBrains Mono, monospace", size=10.5, color=COLORS["text"]),
        hovertemplate=(
            "<b>%{y}</b><br>"
            "Score: <b>%{x}/100</b> · HNDL: <b>%{customdata[4]}</b><br>"
            "TLS: %{customdata[0]} · KEM: %{customdata[1]}<br>"
            "X.509: %{customdata[2]}-%{customdata[3]}b<extra></extra>"
        ),
    )
    chart_height = max(360, len(top_df) * 24 + 84)
    fig = apply_plotly_obsidian_layout(fig, height=chart_height)
    fig.update_xaxes(range=[0, 112], showgrid=True, gridcolor=COLORS["grid"])
    fig.update_yaxes(dtick=1, automargin=True, showgrid=False)
    return fig


def build_latency_chart(ok_df: pd.DataFrame, chart_mode: str = "Boxplot") -> go.Figure:
    """Distribuição de latência TLS (ms) por perfil criptográfico."""
    plot_df = ok_df.copy()
    plot_df["Perfil"] = plot_df.apply(
        lambda r: (
            f"PQC Híbrido ({r['public_key_type']})"
            if r["pqc_ready"]
            else f"{r['public_key_type']} ({r['tls_version']})"
        ),
        axis=1,
    )

    palette = [COLORS["safe"], COLORS["accent_light"], COLORS["warn"], COLORS["crit"], "#A78BFA"]

    if chart_mode == "Histograma":
        fig = px.histogram(
            plot_df,
            x="handshake_ms",
            color="Perfil",
            nbins=15,
            barmode="overlay",
            opacity=0.78,
            title="Distribuição de Latência de Handshake TLS (ms)",
            labels={"handshake_ms": "Latência (ms)", "count": "Endpoints"},
            color_discrete_sequence=palette,
        )
    else:
        fig = px.box(
            plot_df,
            x="Perfil",
            y="handshake_ms",
            color="Perfil",
            points="all",
            hover_data=["domain", "key_exchange_group", "risk_score"],
            title="Latência de Handshake TLS (ms) por Perfil",
            labels={"handshake_ms": "Latência (ms)", "Perfil": ""},
            color_discrete_sequence=palette,
        )
        fig.update_layout(showlegend=False)

    return apply_plotly_obsidian_layout(fig, height=330)


def build_risk_latency_scatter(ok_df: pd.DataFrame) -> go.Figure:
    """Dispersão correlacionando latência de handshake TLS com score de risco PQC."""
    fig = px.scatter(
        ok_df,
        x="handshake_ms",
        y="risk_score",
        color="risk_level",
        color_discrete_map=RISK_COLOR_MAP,
        hover_name="domain",
        hover_data={
            "surface_tier": True,
            "tls_version": True,
            "key_exchange_group": True,
            "handshake_ms": ":.1f",
            "risk_score": True,
        },
        title="Correlação Estatística: Latência TLS × Score de Risco",
        labels={"handshake_ms": "Latência (ms)", "risk_score": "Score PQC", "risk_level": ""},
    )
    fig.update_traces(marker=dict(size=9, line=dict(width=1, color=COLORS["bg"])))
    fig.add_hline(y=80, line_dash="dot", line_color=COLORS["crit_solid"], opacity=0.4)
    fig.add_hline(y=20, line_dash="dot", line_color=COLORS["safe_solid"], opacity=0.4)
    fig = apply_plotly_obsidian_layout(fig, height=330)
    fig.update_yaxes(range=[-5, 108])
    return fig


def parse_manual_domains(raw_text: str) -> List[str]:
    """Converte entrada manual em lista única de domínios normalizados."""
    tokens = raw_text.replace(",", "\n").splitlines()
    domains: List[str] = []
    seen: set[str] = set()
    for token in tokens:
        d = normalize_domain(token)
        if d and d not in seen:
            seen.add(d)
            domains.append(d)
    return domains


def main() -> None:
    """Ponto de entrada da aplicação Streamlit Quantum Radar v2.0."""
    st.set_page_config(
        page_title="Quantum Radar v2.0 | PQC Surface Intelligence",
        page_icon="🛰️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    inject_intelbase_theme()

    if "audit_df" not in st.session_state:
        st.session_state["audit_df"] = analyze_results(
            get_demo_surface_dataset(),
            root_domain="banco-exemplo.com.br",
        )
        st.session_state["audit_target"] = "banco-exemplo.com.br"
        st.session_state["audit_mode_label"] = "DEMO SURFACE · OFFLINE"
        st.session_state["audit_timestamp"] = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")
    if "targets_text" not in st.session_state:
        initial_targets = load_targets(TARGETS_FILE) if TARGETS_FILE.exists() else []
        st.session_state["targets_text"] = "\n".join(initial_targets)

    with st.sidebar:
        st.markdown(
            '<div style="padding-bottom:6px;">'
            '<span class="ib-brand-kicker">INTELBASE // MODULE 01</span>'
            '<div style="font-size:1.15rem;font-weight:700;color:#FAFAFA;letter-spacing:-0.02em;">Quantum Radar</div>'
            '<div class="mono" style="font-size:0.72rem;color:#71717A;">TLS 1.3 HRR &amp; PQC Surface Scanner</div>'
            "</div>",
            unsafe_allow_html=True,
        )
        st.divider()

        st.markdown("##### Superfície Passiva (`crt.sh`)")
        surface_root_input = st.text_input(
            "Domínio raiz investigado",
            placeholder="Ex.: usp.br, caixa.gov.br, btgpactual.com",
        )
        run_surface_audit = st.button(
            "Mapear Subdomínios & Auditar",
            type="primary",
            width="stretch",
        )

        st.divider()
        st.markdown("##### Varredura em Lote (`TLS/443`)")
        with st.form("quick_add_domain", clear_on_submit=True):
            new_domain_input = st.text_input(
                "Adicionar alvo extra",
                placeholder="Ex.: pf.gov.br",
            )
            add_submitted = st.form_submit_button("+ Incluir Alvo", width="stretch")
            if add_submitted and new_domain_input.strip():
                added = parse_manual_domains(new_domain_input)
                current = parse_manual_domains(st.session_state["targets_text"])
                merged = current + [d for d in added if d not in current]
                st.session_state["targets_text"] = "\n".join(merged)
                st.success(f"Adicionado: {', '.join(added)}")

        target_domains = parse_manual_domains(st.session_state["targets_text"])
        st.caption(f"`{len(target_domains)}` endpoints configurados para lote")

        with st.expander("Editar lista de endpoints", expanded=False):
            edited_text = st.text_area(
                "Um domínio por linha",
                value=st.session_state["targets_text"],
                height=160,
                label_visibility="collapsed",
            )
            if edited_text != st.session_state["targets_text"]:
                st.session_state["targets_text"] = edited_text
                target_domains = parse_manual_domains(edited_text)

            c_rst, c_clr = st.columns(2)
            with c_rst:
                if st.button("Restaurar 25", width="stretch") and TARGETS_FILE.exists():
                    st.session_state["targets_text"] = "\n".join(load_targets(TARGETS_FILE))
                    st.rerun()
            with c_clr:
                if st.button("Limpar", width="stretch"):
                    st.session_state["targets_text"] = ""
                    st.rerun()

        with st.expander("Parâmetros do Motor TLS", expanded=False):
            subdomain_limit = st.slider("Limite crt.sh", min_value=3, max_value=25, value=12)
            max_workers = st.slider("Workers paralelos", min_value=1, max_value=20, value=10)
            timeout_sec = st.slider("Timeout socket (s)", min_value=2.0, max_value=15.0, value=5.0, step=0.5)

        run_batch_audit = st.button("Auditar Lista ao Vivo", type="secondary", width="stretch")
        run_demo = st.button("Recarregar Cenário Demo", type="secondary", width="stretch")

    # Execuções de varredura
    if run_surface_audit:
        clean_root = normalize_root_domain(surface_root_input)
        if not clean_root or "." not in clean_root:
            st.sidebar.error("Informe um domínio raiz válido (ex.: usp.br, caixa.gov.br).")
        else:
            progress_bar = st.progress(0.0, text=f"Consultando Certificate Transparency (crt.sh) · {clean_root}...")
            discovered = discover_subdomains(clean_root, limit=subdomain_limit, timeout=8.0)

            def _on_surface_progress(done: int, total: int, domain: str) -> None:
                pct = done / total if total else 1.0
                progress_bar.progress(pct, text=f"Probing TLS ({done}/{total}) · {domain}")

            raw_results = scan_batch(
                discovered,
                max_workers=max_workers,
                timeout=timeout_sec,
                show_progress=False,
                progress_callback=_on_surface_progress,
            )
            progress_bar.empty()

            st.session_state["audit_df"] = analyze_results(raw_results, root_domain=clean_root)
            st.session_state["audit_target"] = clean_root
            st.session_state["audit_mode_label"] = "PASSIVE CT + TLS PROBE"
            st.session_state["audit_timestamp"] = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")

    if run_batch_audit:
        if not target_domains:
            st.sidebar.error("Adicione ao menos 1 domínio válido.")
        else:
            progress_bar = st.progress(0.0, text="Iniciando auditoria TLS/443 em lote...")

            def _on_batch_progress(done: int, total: int, domain: str) -> None:
                progress_bar.progress(done / total if total else 1.0, text=f"Probing TLS ({done}/{total}) · {domain}")

            raw_results = scan_batch(
                target_domains,
                max_workers=max_workers,
                timeout=timeout_sec,
                show_progress=False,
                progress_callback=_on_batch_progress,
            )
            progress_bar.empty()

            st.session_state["audit_df"] = analyze_results(raw_results)
            st.session_state["audit_target"] = f"batch-corpus ({len(target_domains)} hosts)"
            st.session_state["audit_mode_label"] = "LIVE BATCH · TLS/443"
            st.session_state["audit_timestamp"] = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")

    if run_demo:
        st.session_state["audit_df"] = analyze_results(
            get_demo_surface_dataset(),
            root_domain="banco-exemplo.com.br",
        )
        st.session_state["audit_target"] = "banco-exemplo.com.br"
        st.session_state["audit_mode_label"] = "DEMO SURFACE · OFFLINE"
        st.session_state["audit_timestamp"] = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")

    df: pd.DataFrame = st.session_state["audit_df"]
    metrics = compute_summary_metrics(df)
    surface_df = compare_surface_exposure(df)
    ok_df = df[df["status"] == "success"].copy()

    mean_risk = float(metrics["mean_risk_score"])
    pqc_ready_pct = float(metrics["pqc_ready_pct"])
    vuln_pct = float(metrics["vulnerable_shor_pct"])

    if mean_risk >= 70:
        header_tone, header_status = "crit", "HIGH HNDL EXPOSURE"
    elif mean_risk >= 35:
        header_tone, header_status = "warn", "PARTIAL PQC COVERAGE"
    else:
        header_tone, header_status = "safe", "PQC HYBRID PROTECTED"

    # ------------------------------------------------------------------
    # 1. TOP TARGET / ENTITY HEADER BAR
    # ------------------------------------------------------------------
    target_entity = st.session_state.get("audit_target", "surface-target")
    mode_lbl = st.session_state.get("audit_mode_label", "TLS PROBE")
    ts_lbl = st.session_state.get("audit_timestamp", "")

    st.markdown(
        f'<div class="ib-entity-bar">'
        f'<div class="ib-entity-top">'
        f"<div>"
        f'<span class="ib-brand-kicker">QUANTUM RADAR v2.0 // POST-QUANTUM SURFACE INTELLIGENCE</span>'
        f'<h1 class="ib-entity-title"><span class="mono">{html.escape(target_entity)}</span>'
        f'{_badge_html(header_status, tone=header_tone)}</h1>'
        f"</div>"
        f'<div>{_badge_html(mode_lbl, tone="info", dot=False)}</div>'
        f"</div>"
        f'<div class="ib-entity-meta-row">'
        f'<div class="ib-meta-item"><span class="ib-meta-label">Target</span><span class="ib-meta-val">{html.escape(target_entity)}</span></div>'
        f'<div class="ib-meta-item"><span class="ib-meta-label">Engine</span><span class="ib-meta-val">RFC 8446 HRR + crt.sh CT</span></div>'
        f'<div class="ib-meta-item"><span class="ib-meta-label">Sample Size</span><span class="ib-meta-val">{metrics["successful_scans"]}/{metrics["total_audited"]} live endpoints</span></div>'
        f'<div class="ib-meta-item"><span class="ib-meta-label">ML-KEM Coverage</span><span class="ib-meta-val">{pqc_ready_pct:.1f}%</span></div>'
        f'<div class="ib-meta-item"><span class="ib-meta-label">Timestamp</span><span class="ib-meta-val">{html.escape(ts_lbl)}</span></div>'
        f"</div>"
        f"</div>",
        unsafe_allow_html=True,
    )

    # ------------------------------------------------------------------
    # 4. PÍLULAS DE ENTIDADES / PROTOCOLOS / ALGORITMOS DETECTADOS
    # ------------------------------------------------------------------
    if not ok_df.empty:
        pills: List[str] = []
        for kem, cnt in ok_df["key_exchange_group"].fillna("Unknown").value_counts().items():
            is_pqc = "MLKEM" in str(kem).upper() or "KYBER" in str(kem).upper()
            dot_c = COLORS["safe"] if is_pqc else COLORS["warn"]
            pills.append(
                f'<span class="ib-pill"><span style="color:{dot_c};">●</span>KEM:{html.escape(str(kem))}'
                f'<span class="ib-pill-count">×{int(cnt)}</span></span>'
            )
        for tls_v, cnt in ok_df["tls_version"].fillna("Unknown").value_counts().items():
            dot_c = COLORS["accent_light"] if tls_v == "TLSv1.3" else COLORS["crit"]
            pills.append(
                f'<span class="ib-pill"><span style="color:{dot_c};">●</span>{html.escape(str(tls_v))}'
                f'<span class="ib-pill-count">×{int(cnt)}</span></span>'
            )
        for pk_t, cnt in ok_df["public_key_type"].fillna("Unknown").value_counts().items():
            pills.append(
                f'<span class="ib-pill">X.509:{html.escape(str(pk_t))}'
                f'<span class="ib-pill-count">×{int(cnt)}</span></span>'
            )
        st.markdown(
            f'<div style="margin-bottom:14px;"><div class="ib-pill-wrap">{"".join(pills)}</div></div>',
            unsafe_allow_html=True,
        )

    # ------------------------------------------------------------------
    # 2. CARDS DE "ASSESSMENT & WHY THIS SCORE" (EXPLICABILIDADE)
    # ------------------------------------------------------------------
    n_ok = max(1, int(metrics["successful_scans"]))
    n_pqc = int(ok_df["pqc_ready"].sum()) if not ok_df.empty else 0
    n_tls12 = int((ok_df["tls_version"] != "TLSv1.3").sum()) if not ok_df.empty else 0
    n_rsa2048 = (
        int(((ok_df["public_key_type"] == "RSA") & (ok_df["public_key_bits"].fillna(0) <= 2048)).sum())
        if not ok_df.empty
        else 0
    )
    n_classic_tls13 = max(0, n_ok - n_pqc - n_tls12)

    # Card 1: HNDL Risk Assessment
    hndl_score = int(round(mean_risk))
    hndl_tone = "crit" if hndl_score >= 70 else "warn" if hndl_score >= 35 else "safe"
    hndl_badge = "CRÍTICO" if hndl_tone == "crit" else "MODERADO" if hndl_tone == "warn" else "CONTROLADO"
    hndl_factors = [
        (
            f"+{int(round((n_classic_tls13 / n_ok) * 55))}",
            "warn" if n_classic_tls13 > 0 else "info",
            f'<span class="mono">{n_classic_tls13}/{n_ok}</span> endpoints em TLS 1.3 sem KeyShare híbrido PQC',
        ),
        (
            f"+{int(round((n_tls12 / n_ok) * 85))}",
            "neg" if n_tls12 > 0 else "pos",
            f'<span class="mono">{n_tls12}/{n_ok}</span> hosts legados em <span class="mono">TLSv1.2</span> sem PFS pós-quântico',
        ),
        (
            f"+{int(round((n_rsa2048 / n_ok) * 30))}",
            "neg" if n_rsa2048 > 0 else "pos",
            f'<span class="mono">{n_rsa2048}/{n_ok}</span> certificados <span class="mono">RSA ≤ 2048b</span> vulneráveis a Shor',
        ),
        (
            f"-{int(round((n_pqc / n_ok) * 75))}",
            "pos" if n_pqc > 0 else "warn",
            f'<span class="mono">{n_pqc}/{n_ok}</span> bordas com <span class="mono">ML-KEM-768</span> negociado via HRR',
        ),
    ]

    # Card 2: Edge Illusion Assessment (Gap Borda CDN vs Subdomínios)
    edge_pqc, sub_pqc, edge_risk, sub_risk, n_sub = 0.0, 0.0, mean_risk, mean_risk, 0
    if not surface_df.empty:
        e_rows = surface_df[surface_df["surface_tier"] == SURFACE_TIER_EDGE]
        s_rows = surface_df[surface_df["surface_tier"] == SURFACE_TIER_SUBDOMAIN]
        if not e_rows.empty:
            edge_pqc = float(e_rows["pqc_adoption_pct"].iloc[0])
            edge_risk = float(e_rows["mean_risk_score"].iloc[0])
        if not s_rows.empty:
            sub_pqc = float(s_rows["pqc_adoption_pct"].iloc[0])
            sub_risk = float(s_rows["mean_risk_score"].iloc[0])
            n_sub = int(s_rows["targets_count"].iloc[0])

    pqc_gap = max(0.0, edge_pqc - sub_pqc)
    risk_gap = max(0.0, sub_risk - edge_risk)
    illusion_score = int(round(min(100.0, pqc_gap * 0.55 + risk_gap * 0.45)))
    ill_tone = "crit" if illusion_score >= 60 else "warn" if illusion_score >= 25 else "safe"
    ill_badge = "ASSIMETRIA ALTA" if ill_tone == "crit" else "DIVERGENTE" if ill_tone == "warn" else "UNIFORME"
    ill_factors = [
        (
            f"+{int(round(pqc_gap * 0.55))}",
            "neg" if pqc_gap >= 40 else "warn" if pqc_gap > 0 else "pos",
            f'Gap ML-KEM: Borda <span class="mono">{edge_pqc:.0f}%</span> vs. Subdomínios <span class="mono">{sub_pqc:.0f}%</span>',
        ),
        (
            f"+{int(round(risk_gap * 0.45))}",
            "neg" if risk_gap >= 35 else "warn" if risk_gap > 0 else "pos",
            f'Delta de risco: Subdomínios <span class="mono">{sub_risk:.1f}</span> vs. Borda <span class="mono">{edge_risk:.1f}</span>',
        ),
        (
            f"{n_sub} hosts",
            "info",
            f'Superfície interna descoberta passivamente sem proxy CDN PQC',
        ),
        (
            f"{metrics['median_handshake_ms']:.0f}ms",
            "pos",
            f'Mediana global de handshake TLS medida em tempo real',
        ),
    ]

    # Card 3: Prontidão NIST FIPS 203/204
    readiness_score = max(0, min(100, int(round(100.0 - mean_risk))))
    rdy_tone = "safe" if readiness_score >= 70 else "warn" if readiness_score >= 35 else "crit"
    rdy_badge = "PRONTO PQC" if rdy_tone == "safe" else "EM TRANSIÇÃO" if rdy_tone == "warn" else "LEGADO EXPOSTO"
    tls13_pct = ((n_ok - n_tls12) / n_ok) * 100.0
    min_exp_days = int(ok_df["cert_days_remaining"].dropna().min()) if not ok_df.empty and not ok_df["cert_days_remaining"].dropna().empty else 0
    rdy_factors = [
        (
            f"+{int(round(pqc_ready_pct * 0.55))}",
            "pos" if pqc_ready_pct > 0 else "neg",
            f'Cobertura <span class="mono">FIPS 203 (ML-KEM-768)</span> em <span class="mono">{pqc_ready_pct:.1f}%</span> da amostra',
        ),
        (
            f"+{int(round(tls13_pct * 0.30))}",
            "pos" if tls13_pct >= 70 else "warn",
            f'Suporte <span class="mono">TLSv1.3</span> verificado em <span class="mono">{tls13_pct:.0f}%</span> dos ativos',
        ),
        (
            f"-{int(round(metrics['cert_classical_pct'] * 0.15))}",
            "warn",
            f'Assinaturas X.509 clássicas (<span class="mono">{metrics["cert_classical_pct"]:.0f}%</span> pré-FIPS 204 ML-DSA)',
        ),
        (
            f"{min_exp_days}d",
            "warn" if min_exp_days < 30 else "info",
            f'Menor janela residual de expiração X.509 detectada',
        ),
    ]

    ac1, ac2, ac3 = st.columns(3)
    with ac1:
        render_assessment_card("Exposição HNDL da Superfície", hndl_score, hndl_badge, hndl_tone, hndl_factors)
    with ac2:
        render_assessment_card("Índice de Ilusão de Borda", illusion_score, ill_badge, ill_tone, ill_factors)
    with ac3:
        render_assessment_card("Prontidão NIST FIPS 203/204", readiness_score, rdy_badge, rdy_tone, rdy_factors)

    st.markdown("<div style='height:12px;'></div>", unsafe_allow_html=True)

    # KPI Strip
    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card(
            "Endpoints Auditados",
            f"{metrics['total_audited']}",
            f"{metrics['successful_scans']} OK · {metrics['failed_scans']} falhas",
        )
    with k2:
        render_kpi_card(
            "Vulneráveis a HNDL",
            f"{vuln_pct:.1f}%",
            f"X.509 clássicos: {metrics['cert_classical_pct']:.1f}%",
        )
    with k3:
        render_kpi_card(
            "Score Médio / Mediana",
            f"{mean_risk:.1f} / {metrics['median_risk_score']:.1f}",
            f"Desvio-padrão: ±{metrics['std_risk_score']:.1f}",
        )
    with k4:
        render_kpi_card(
            "Handshake TLS (p50)",
            f"{metrics['median_handshake_ms']:.1f} ms",
            f"Média: {metrics['mean_handshake_ms']:.1f} ms",
        )

    st.markdown("<div style='height:12px;'></div>", unsafe_allow_html=True)

    # ------------------------------------------------------------------
    # ABAS PRINCIPAIS
    # ------------------------------------------------------------------
    tab_intel, tab_table, tab_method = st.tabs(
        [
            "Surface Intelligence & Telemetria",
            "Inventário Forense & Dossiês",
            "Audit Log & Especificação NIST",
        ]
    )

    with tab_intel:
        if ok_df.empty:
            st.warning("Nenhum domínio respondeu com sucesso ao handshake TLS.")
        else:
            r1c1, r1c2 = st.columns([1.32, 1])
            with r1c1:
                st.plotly_chart(build_edge_illusion_chart(surface_df), width="stretch")
            with r1c2:
                st.plotly_chart(build_key_distribution_chart(ok_df), width="stretch")

            # 3. TIMELINE / AUDIT LOG DE ACHADOS DA EXECUÇÃO
            audit_events: List[Tuple[str, str, str, str, str]] = []
            pqc_hosts = ok_df[ok_df["pqc_ready"]]["domain"].tolist()
            if pqc_hosts:
                sample_pqc = ", ".join(html.escape(h) for h in pqc_hosts[:3])
                audit_events.append(
                    (
                        "STAGE 01 · HRR",
                        "ML-KEM READY",
                        "safe",
                        "Troca híbrida pós-quântica confirmada na borda:",
                        f'<span class="mono">{sample_pqc}</span> negociaram <span class="mono">X25519MLKEM768</span>.',
                    )
                )
            crit_df = ok_df[ok_df["risk_level"] == "Crítico"].sort_values("risk_score", ascending=False)
            if not crit_df.empty:
                top_c = crit_df.iloc[0]
                audit_events.append(
                    (
                        "STAGE 02 · HNDL",
                        "CRITICAL HOST",
                        "crit",
                        f"Exposição crítica em {top_c['domain']}:",
                        f'operando <span class="mono">{html.escape(str(top_c["tls_version"]))}</span> com '
                        f'<span class="mono">{html.escape(str(top_c["public_key_type"]))}-{int(top_c["public_key_bits"] or 0)}b</span> '
                        f'(Score <span class="mono">{int(top_c["risk_score"])}/100</span>, handshake <span class="mono">{top_c["handshake_ms"]:.1f} ms</span>).',
                    )
                )
            if illusion_score >= 25:
                audit_events.append(
                    (
                        "STAGE 03 · CT",
                        "EDGE ILLUSION",
                        "warn",
                        "Assimetria detectada entre vitrine CDN e subdomínios:",
                        f'adoção PQC cai de <span class="mono">{edge_pqc:.1f}%</span> na borda para '
                        f'<span class="mono">{sub_pqc:.1f}%</span> na infraestrutura interna exposta.',
                    )
                )
            corr_val = metrics["latency_risk_correlation"]
            corr_txt = f"r = {corr_val:+.3f}" if corr_val is not None else "amostra constante"
            audit_events.append(
                (
                    "STAGE 04 · STAT",
                    "TELEMETRY",
                    "info",
                    "Correlação linear Latência TLS × Score PQC:",
                    f'<span class="mono">{corr_txt}</span> · mediana global <span class="mono">{metrics["median_handshake_ms"]:.1f} ms</span>.',
                )
            )
            render_audit_timeline(
                "Intelligence Findings Log",
                f"{len(audit_events)} EVENTOS CORRELACIONADOS",
                audit_events,
            )

            show_all_hndl = st.toggle(
                f"Expandir todos os {len(metrics['hndl_ranking'])} endpoints no ranking HNDL",
                value=len(metrics["hndl_ranking"]) <= 15,
            )
            st.plotly_chart(
                build_hndl_ranking_chart(metrics["hndl_ranking"], show_all=show_all_hndl),
                width="stretch",
            )

            r3c1, r3c2 = st.columns(2)
            with r3c1:
                lat_mode = st.radio(
                    "Visualização de latência",
                    options=["Boxplot", "Histograma"],
                    horizontal=True,
                    label_visibility="collapsed",
                )
                st.plotly_chart(build_latency_chart(ok_df, chart_mode=lat_mode), width="stretch")
            with r3c2:
                st.plotly_chart(build_risk_latency_scatter(ok_df), width="stretch")

    with tab_table:
        f1, f2, f3, f4 = st.columns([1.1, 1.1, 1.1, 1.2])
        all_tiers = sorted(df["surface_tier"].dropna().unique().tolist()) if "surface_tier" in df.columns else []
        all_levels = sorted(df["risk_level"].dropna().unique().tolist())
        all_keys = sorted(df["public_key_type"].fillna("N/A").unique().tolist())

        with f1:
            selected_tiers = st.multiselect("Camada", options=all_tiers, default=all_tiers)
        with f2:
            selected_levels = st.multiselect("Classificação", options=all_levels, default=all_levels)
        with f3:
            selected_keys = st.multiselect("Chave X.509", options=all_keys, default=all_keys)
        with f4:
            search_query = st.text_input("Filtrar host", placeholder="Ex.: vpn, api, gov.br...")

        filtered_df = df.copy()
        filtered_df["public_key_type_display"] = filtered_df["public_key_type"].fillna("N/A")
        if "surface_tier" not in filtered_df.columns:
            filtered_df["surface_tier"] = SURFACE_TIER_EDGE

        filtered_df = filtered_df[
            filtered_df["surface_tier"].isin(selected_tiers)
            & filtered_df["risk_level"].isin(selected_levels)
            & filtered_df["public_key_type_display"].isin(selected_keys)
        ]
        if search_query.strip():
            filtered_df = filtered_df[
                filtered_df["domain"].str.contains(search_query.strip(), case=False, na=False)
            ]

        filtered_df = filtered_df.sort_values(by=["risk_score", "domain"], ascending=[False, True], na_position="last")

        display_cols = [
            "domain",
            "surface_tier",
            "resolved_ip",
            "risk_score",
            "risk_level",
            "hndl_exposure",
            "tls_version",
            "key_exchange_group",
            "public_key_type",
            "public_key_bits",
            "handshake_ms",
            "cert_days_remaining",
            "nist_recommendation",
        ]
        for col in display_cols:
            if col not in filtered_df.columns:
                filtered_df[col] = None

        st.dataframe(
            filtered_df[display_cols],
            width="stretch",
            hide_index=True,
            column_config={
                "domain": st.column_config.TextColumn("Endpoint", width="medium"),
                "surface_tier": st.column_config.TextColumn("Camada", width="medium"),
                "resolved_ip": st.column_config.TextColumn("IP", width="small"),
                "risk_score": st.column_config.ProgressColumn("Score PQC", min_value=0, max_value=100, format="%d"),
                "risk_level": st.column_config.TextColumn("Risco", width="medium"),
                "hndl_exposure": st.column_config.TextColumn("HNDL", width="small"),
                "tls_version": st.column_config.TextColumn("TLS", width="small"),
                "key_exchange_group": st.column_config.TextColumn("KeyShare (KEM)", width="medium"),
                "public_key_type": st.column_config.TextColumn("X.509", width="small"),
                "public_key_bits": st.column_config.NumberColumn("Bits", format="%d"),
                "handshake_ms": st.column_config.NumberColumn("RTT TLS", format="%.1f ms"),
                "cert_days_remaining": st.column_config.NumberColumn("TTL Cert", format="%d d"),
                "nist_recommendation": st.column_config.TextColumn("Plano de Migração NIST", width="large"),
            },
        )

        exp1, exp2, _ = st.columns([1, 1, 2])
        timestamp_slug = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M")
        csv_bytes = filtered_df[display_cols].to_csv(index=False).encode("utf-8-sig")

        json_payload = {
            "version": "2.0.0",
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "summary": {k: v for k, v in metrics.items() if k != "hndl_ranking"},
            "surface_comparison": surface_df.to_dict(orient="records"),
            "targets": filtered_df[display_cols].where(pd.notnull(filtered_df[display_cols]), None).to_dict(orient="records"),
        }
        json_bytes = json.dumps(json_payload, indent=2, ensure_ascii=False).encode("utf-8")

        with exp1:
            st.download_button(
                label="Exportar CSV",
                data=csv_bytes,
                file_name=f"quantum_radar_v2_{timestamp_slug}.csv",
                mime="text/csv",
                width="stretch",
            )
        with exp2:
            st.download_button(
                label="Exportar JSON",
                data=json_bytes,
                file_name=f"quantum_radar_v2_{timestamp_slug}.json",
                mime="application/json",
                width="stretch",
            )

        if not filtered_df.empty:
            st.markdown("<div style='height:10px;'></div>", unsafe_allow_html=True)
            selected_domain = st.selectbox("Dossiê de Entidade Individual", options=filtered_df["domain"].tolist())
            rec = filtered_df[filtered_df["domain"] == selected_domain].iloc[0]
            rec_tone = (
                "safe"
                if rec["risk_level"] == "Pronto / Híbrido PQC"
                else "warn"
                if rec["risk_level"] == "Alto"
                else "crit"
            )
            score_disp = "N/A" if pd.isna(rec["risk_score"]) else f"{int(rec['risk_score'])}/100"
            issuer_val = rec.get("cert_issuer") if "cert_issuer" in rec else None
            source_val = rec.get("key_exchange_source") if "key_exchange_source" in rec else None
            bits_str = f"{int(rec['public_key_bits'])}b" if pd.notna(rec["public_key_bits"]) else "N/A"

            render_audit_timeline(
                f"Entity Dossier // {rec['domain']}",
                f"IP {rec['resolved_ip'] or 'N/A'} · SCORE {score_disp}",
                [
                    (
                        "LAYER · TIER",
                        str(rec["risk_level"]).upper(),
                        rec_tone,
                        f"Classificação de Superfície: {rec['surface_tier']}",
                        f' · Exposição HNDL: <span class="mono">{html.escape(str(rec["hndl_exposure"]))}</span>.',
                    ),
                    (
                        "TLS · KEM",
                        str(rec["tls_version"] or "N/A"),
                        "safe" if rec.get("pqc_ready") else "warn",
                        f"KeyShare negociado: {rec['key_exchange_group'] or 'N/A'}",
                        f' (<span class="mono">{html.escape(str(source_val or "socket probe"))}</span>).',
                    ),
                    (
                        "X.509 · PKI",
                        f"{rec['public_key_type'] or 'N/A'}-{bits_str}",
                        "info",
                        f"Autoridade Emissora: {issuer_val or 'N/A'}",
                        f' · validade residual <span class="mono">{int(rec["cert_days_remaining"]) if pd.notna(rec["cert_days_remaining"]) else 0} dias</span>.',
                    ),
                    (
                        "NIST · ACTION",
                        "REMEDIATION",
                        rec_tone,
                        "Diretriz Técnica:",
                        html.escape(str(rec["nist_recommendation"] or "N/A")),
                    ),
                ],
            )

    with tab_method:
        render_audit_timeline(
            "Arquitetura de Inspeção & Rubrica Pós-Quântica NIST",
            "PROTOCOL SPECIFICATION",
            [
                (
                    "SPEC 01 · CT",
                    "CRT.SH RECON",
                    "info",
                    "Descoberta Passiva de Superfície:",
                    "Enumera certificados históricos em logs públicos de Certificate Transparency, filtrando wildcards e validando resolução DNS ativa para expor o contraste entre vitrines CDN e subdomínios diretos.",
                ),
                (
                    "SPEC 02 · HRR",
                    "RFC 8446",
                    "safe",
                    "Detecção Verificável de KeyShare Híbrido:",
                    'Inspeciona a negociação real de grupos <span class="mono">X25519MLKEM768</span> (<span class="mono">0x11EC</span>) e <span class="mono">SecP256r1MLKEM768</span> sem falsos positivos quando o cliente TLS omite o grupo.',
                ),
                (
                    "FIPS 203 · KEM",
                    "SCORE 0–20",
                    "safe",
                    "ML-KEM (Module-Lattice Key-Encapsulation):",
                    "Mitiga diretamente ataques Harvest Now, Decrypt Later (HNDL) no sigilo de sessão TLS 1.3.",
                ),
                (
                    "FIPS 204 · SIG",
                    "SCORE 50–100",
                    "warn",
                    "ML-DSA & SLH-DSA (FIPS 205):",
                    'Substituem assinaturas <span class="mono">RSA-2048</span> e <span class="mono">ECDSA-P256</span> vulneráveis ao algoritmo quântico de Shor.',
                ),
            ],
        )


if __name__ == "__main__":
    main()
