"""Quantum Radar v2.0 — Dashboard Executivo Ultra-Minimalista de Prontidão PQC.

Interface limpa de alta densidade informacional em Streamlit + Plotly para auditoria
de handshakes TLS, descoberta passiva de superfície via Certificate Transparency (crt.sh)
e análise estatística da "Ilusão de Borda" (Borda CDN vs. Subdomínios Expostos).
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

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

# Paleta Executiva Ultra-Minimalista
COLORS = {
    "bg": "#0B0E14",
    "card": "#111620",
    "border": "#1E2634",
    "text": "#E6EDF3",
    "muted": "#8B949E",
    "ready": "#10B981",     # Verde esmeralda — Pronto / Híbrido PQC
    "high": "#F59E0B",      # Âmbar — Risco Alto
    "critical": "#EF4444",  # Vermelho coral — Crítico
    "accent": "#60A5FA",    # Azul sóbrio — Informativo
}

RISK_COLOR_MAP = {
    "Pronto / Híbrido PQC": COLORS["ready"],
    "Alto": COLORS["high"],
    "Crítico": COLORS["critical"],
    "Erro": "#64748B",
}


def inject_executive_theme() -> None:
    """Aplica estilo ultra-minimalista com fundo #0B0E14, cards #111620 e bordas 1px #1E2634."""
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap');

        html, body, [data-testid="stAppViewContainer"] {
            background-color: #0B0E14;
            color: #E6EDF3;
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
        }

        [data-testid="stHeader"] {
            background-color: #0B0E14;
            border-bottom: 1px solid #1E2634;
        }

        [data-testid="stSidebar"] {
            background-color: #0E121A;
            border-right: 1px solid #1E2634;
        }

        [data-testid="stSidebar"] * {
            color: #E6EDF3;
        }

        .block-container {
            padding-top: 1.75rem;
            padding-bottom: 2.25rem;
            max-width: 1420px;
        }

        .mono {
            font-family: 'JetBrains Mono', monospace;
        }

        /* Header Executivo */
        .qr-header {
            display: flex;
            justify-content: space-between;
            align-items: flex-end;
            flex-wrap: wrap;
            gap: 12px;
            padding-bottom: 14px;
            margin-bottom: 18px;
            border-bottom: 1px solid #1E2634;
        }

        .qr-title {
            font-size: 1.55rem;
            font-weight: 700;
            letter-spacing: -0.02em;
            color: #F3F6FA;
            margin: 0;
        }

        .qr-version {
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.72rem;
            color: #8B949E;
            border: 1px solid #1E2634;
            background: #111620;
            padding: 2px 7px;
            border-radius: 4px;
            margin-left: 8px;
            vertical-align: middle;
        }

        .qr-sub {
            color: #8B949E;
            font-size: 0.88rem;
            margin: 4px 0 0 0;
        }

        .qr-status {
            display: inline-flex;
            align-items: center;
            gap: 7px;
            padding: 5px 11px;
            border-radius: 6px;
            background: #111620;
            border: 1px solid #1E2634;
            color: #C9D1D9;
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.73rem;
        }

        .qr-dot {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            background: #10B981;
            display: inline-block;
        }

        /* Cards KPI Flat */
        .qr-kpi {
            background: #111620;
            border: 1px solid #1E2634;
            border-top: 2px solid var(--accent, #60A5FA);
            border-radius: 8px;
            padding: 14px 16px;
            height: 100%;
        }

        .qr-kpi-label {
            font-size: 0.72rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: #8B949E;
            font-weight: 600;
            margin-bottom: 6px;
        }

        .qr-kpi-value {
            font-family: 'JetBrains Mono', monospace;
            font-size: 1.75rem;
            font-weight: 600;
            color: #F3F6FA;
            line-height: 1.15;
            margin-bottom: 4px;
        }

        .qr-kpi-sub {
            font-size: 0.77rem;
            color: #8B949E;
        }

        /* Painéis Flat */
        .qr-panel {
            background: #111620;
            border: 1px solid #1E2634;
            border-radius: 8px;
            padding: 16px 18px;
            margin-bottom: 12px;
        }

        .qr-panel-title {
            font-size: 0.76rem;
            font-weight: 600;
            letter-spacing: 0.06em;
            text-transform: uppercase;
            color: #8B949E;
            margin-bottom: 8px;
        }

        .qr-badge {
            display: inline-block;
            padding: 2px 9px;
            border-radius: 4px;
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.72rem;
            font-weight: 600;
        }

        /* Botões limpos */
        .stButton > button[kind="primary"] {
            background-color: #10B981;
            color: #06130E;
            font-weight: 600;
            border: 1px solid #10B981;
            border-radius: 6px;
        }

        .stButton > button[kind="primary"]:hover {
            background-color: #059669;
            border-color: #059669;
            color: #FFFFFF;
        }

        .stButton > button[kind="secondary"], .stDownloadButton > button {
            background-color: #111620;
            color: #E6EDF3;
            border: 1px solid #1E2634;
            border-radius: 6px;
            font-weight: 500;
        }

        .stButton > button[kind="secondary"]:hover, .stDownloadButton > button:hover {
            border-color: #334155;
            background-color: #161D2B;
        }

        /* Abas sóbrias */
        .stTabs [data-baseweb="tab-list"] {
            gap: 4px;
            border-bottom: 1px solid #1E2634;
        }

        .stTabs [data-baseweb="tab"] {
            background: transparent;
            padding: 8px 14px;
            color: #8B949E;
            font-weight: 500;
            font-size: 0.88rem;
        }

        .stTabs [aria-selected="true"] {
            color: #F3F6FA !important;
            border-bottom: 2px solid #10B981 !important;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def get_demo_surface_dataset() -> List[Dict[str, Any]]:
    """Dataset demonstrativo ilustrando o contraste Borda CDN vs. Subdomínios Expostos."""
    return [
        # Borda CDN (Vitrine protegida por Cloudflare/Akamai/Azure com ML-KEM-768)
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
        # Subdomínios expostos (infraestrutura direta sem CDN PQC)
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


def render_kpi_card(label: str, value: str, subtitle: str, accent: str) -> None:
    """Renderiza um card KPI flat minimalista."""
    st.markdown(
        f"""
        <div class="qr-kpi" style="--accent: {accent};">
            <div class="qr-kpi-label">{label}</div>
            <div class="qr-kpi-value">{value}</div>
            <div class="qr-kpi-sub">{subtitle}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def apply_plotly_executive_layout(fig: go.Figure, height: int = 340) -> go.Figure:
    """Padroniza gráficos Plotly sem ruído visual: sem grade no eixo X e linhas sutis no eixo Y."""
    fig.update_layout(
        template="plotly_dark",
        height=height,
        paper_bgcolor=COLORS["card"],
        plot_bgcolor=COLORS["bg"],
        font=dict(family="Inter, sans-serif", color=COLORS["text"], size=12),
        margin=dict(l=16, r=20, t=44, b=20),
        title_font=dict(size=13.5, color="#F3F6FA"),
        legend=dict(
            bgcolor="rgba(0,0,0,0)",
            orientation="h",
            yanchor="bottom",
            y=1.02,
            xanchor="right",
            x=1.0,
            font=dict(size=11, color=COLORS["muted"]),
        ),
    )
    fig.update_xaxes(showgrid=False, zeroline=False, tickfont=dict(color=COLORS["muted"]))
    fig.update_yaxes(showgrid=True, gridcolor=COLORS["border"], zeroline=False, tickfont=dict(color=COLORS["muted"]))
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
        return apply_plotly_executive_layout(fig, height=340)

    short_labels = [
        "Borda / Domínio Principal" if t == SURFACE_TIER_EDGE else "Subdomínios Expostos"
        for t in surface_df["surface_tier"]
    ]
    counts = surface_df["targets_count"].tolist()
    x_labels = [f"{lbl} (n={n})" for lbl, n in zip(short_labels, counts)]

    fig.add_trace(
        go.Bar(
            name="Prontidão PQC / ML-KEM (%)",
            x=x_labels,
            y=surface_df["pqc_adoption_pct"],
            marker_color=COLORS["ready"],
            text=[f"{v:.1f}%" for v in surface_df["pqc_adoption_pct"]],
            textposition="outside",
            textfont=dict(family="JetBrains Mono, monospace", size=11, color=COLORS["ready"]),
            hovertemplate="<b>%{x}</b><br>Adoção PQC (ML-KEM): <b>%{y:.1f}%</b><extra></extra>",
        )
    )
    fig.add_trace(
        go.Bar(
            name="Score Médio de Risco (0–100)",
            x=x_labels,
            y=surface_df["mean_risk_score"],
            marker_color=COLORS["critical"],
            text=[f"{v:.1f}" for v in surface_df["mean_risk_score"]],
            textposition="outside",
            textfont=dict(family="JetBrains Mono, monospace", size=11, color=COLORS["critical"]),
            hovertemplate="<b>%{x}</b><br>Score Médio de Risco: <b>%{y:.1f}</b><extra></extra>",
        )
    )

    fig.update_layout(
        title="Ilusão de Borda: Borda CDN vs. Subdomínios Expostos",
        barmode="group",
        bargap=0.35,
        bargroupgap=0.12,
    )
    fig = apply_plotly_executive_layout(fig, height=350)
    fig.update_yaxes(range=[0, 115], title_text="Escala (% / Score)")
    return fig


def build_key_distribution_chart(ok_df: pd.DataFrame) -> go.Figure:
    """Gráfico de rosca minimalista da distribuição de algoritmos assimétricos X.509."""
    counts = ok_df["public_key_type"].fillna("Desconhecido").value_counts().reset_index()
    counts.columns = ["Algoritmo", "Total"]

    palette = {
        "RSA": COLORS["critical"],
        "ECDSA": COLORS["accent"],
        "Ed25519": COLORS["ready"],
        "Ed448": COLORS["high"],
        "DSA": COLORS["muted"],
    }
    colors = [palette.get(a, COLORS["muted"]) for a in counts["Algoritmo"]]

    fig = go.Figure(
        data=[
            go.Pie(
                labels=counts["Algoritmo"],
                values=counts["Total"],
                hole=0.64,
                marker=dict(colors=colors, line=dict(color=COLORS["card"], width=2)),
                textinfo="label+percent",
                textfont=dict(size=11.5),
                hovertemplate="<b>%{label}</b><br>Domínios: %{value} (%{percent})<extra></extra>",
            )
        ]
    )
    fig.update_layout(
        title="Algoritmos de Chave Pública (X.509)",
        annotations=[
            dict(
                text=f"<b>{len(ok_df)}</b><br><span style='font-size:11px;color:#8B949E'>alvos OK</span>",
                x=0.5,
                y=0.5,
                font=dict(family="JetBrains Mono, monospace", size=18, color="#F3F6FA"),
                showarrow=False,
            )
        ],
    )
    return apply_plotly_executive_layout(fig, height=350)


def build_hndl_ranking_chart(hndl_df: pd.DataFrame, show_all: bool = False) -> go.Figure:
    """Ranking horizontal de exposição HNDL com todos os rótulos visíveis e cores semânticas."""
    subset = hndl_df if show_all else hndl_df.head(15)
    top_df = subset.iloc[::-1]
    title = (
        f"Exposição HNDL (Todos os {len(top_df)} alvos)"
        if show_all
        else f"Ranking de Exposição HNDL (Top {len(top_df)} de {len(hndl_df)})"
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
        labels={"risk_score": "Score PQC (0–100)", "domain": "", "risk_level": ""},
    )
    fig.update_traces(
        textposition="outside",
        textfont=dict(family="JetBrains Mono, monospace", size=10.5),
        hovertemplate=(
            "<b>%{y}</b><br>"
            "Score: <b>%{x}</b> | HNDL: <b>%{customdata[4]}</b><br>"
            "TLS: %{customdata[0]} | KEM: %{customdata[1]}<br>"
            "Certificado: %{customdata[2]}-%{customdata[3]} bits<extra></extra>"
        ),
    )
    chart_height = max(380, len(top_df) * 24 + 80)
    fig = apply_plotly_executive_layout(fig, height=chart_height)
    fig.update_xaxes(range=[0, 112], showgrid=False)
    fig.update_yaxes(dtick=1, automargin=True, showgrid=False, tickfont=dict(family="JetBrains Mono, monospace", size=11))
    return fig


def build_latency_chart(ok_df: pd.DataFrame, chart_mode: str = "Boxplot") -> go.Figure:
    """Distribuição de latência TLS (ms) por perfil criptográfico."""
    plot_df = ok_df.copy()
    plot_df["Perfil"] = plot_df.apply(
        lambda r: (
            f"Híbrido PQC ({r['public_key_type']})"
            if r["pqc_ready"]
            else f"{r['public_key_type']} ({r['tls_version']})"
        ),
        axis=1,
    )

    palette = [COLORS["ready"], COLORS["accent"], COLORS["high"], COLORS["critical"], "#A78BFA"]

    if chart_mode == "Histograma":
        fig = px.histogram(
            plot_df,
            x="handshake_ms",
            color="Perfil",
            nbins=15,
            barmode="overlay",
            opacity=0.78,
            title="Histograma de Latência TLS (ms)",
            labels={"handshake_ms": "Latência (ms)", "count": "Domínios"},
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
            title="Latência de Handshake (ms) por Perfil",
            labels={"handshake_ms": "Latência (ms)", "Perfil": ""},
            color_discrete_sequence=palette,
        )
        fig.update_layout(showlegend=False)

    return apply_plotly_executive_layout(fig, height=340)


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
        title="Correlação: Latência TLS × Score de Risco",
        labels={"handshake_ms": "Latência (ms)", "risk_score": "Score PQC", "risk_level": ""},
    )
    fig.update_traces(marker=dict(size=9, line=dict(width=1, color=COLORS["bg"])))
    fig.add_hline(y=80, line_dash="dot", line_color=COLORS["critical"], opacity=0.4)
    fig.add_hline(y=20, line_dash="dot", line_color=COLORS["ready"], opacity=0.4)
    fig = apply_plotly_executive_layout(fig, height=340)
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
    inject_executive_theme()

    # Inicialização de estado da sessão
    if "audit_df" not in st.session_state:
        st.session_state["audit_df"] = None
    if "audit_mode_label" not in st.session_state:
        st.session_state["audit_mode_label"] = "AGUARDANDO"
    if "audit_timestamp" not in st.session_state:
        st.session_state["audit_timestamp"] = None
    if "targets_text" not in st.session_state:
        initial_targets = load_targets(TARGETS_FILE) if TARGETS_FILE.exists() else []
        st.session_state["targets_text"] = "\n".join(initial_targets)

    # ------------------------------------------------------------------
    # BARRA LATERAL EXECUTIVA
    # ------------------------------------------------------------------
    with st.sidebar:
        st.markdown("### 🛰️ Quantum Radar")
        st.caption("v2.0 · Auditoria TLS PQC & Superfície Passiva")
        st.divider()

        # 1. MODO AUDITORIA DE SUPERFÍCIE (crt.sh)
        st.markdown("##### Auditoria de Superfície (`crt.sh`)")
        surface_root_input = st.text_input(
            "Auditar Superfície Completa de um Domínio",
            placeholder="Ex.: usp.br, caixa.gov.br, btgpactual.com",
        )
        run_surface_audit = st.button(
            "🔍 Mapear Subdomínios & Auditar",
            type="primary",
            width="stretch",
        )

        st.divider()

        # 2. MODO LISTA EM LOTE (targets.txt + adição rápida)
        st.markdown("##### Auditoria em Lote")
        with st.form("quick_add_domain", clear_on_submit=True):
            new_domain_input = st.text_input(
                "Adicionar domínio extra à lista",
                placeholder="Ex.: pf.gov.br",
            )
            add_submitted = st.form_submit_button("➕ Adicionar", width="stretch")
            if add_submitted and new_domain_input.strip():
                added = parse_manual_domains(new_domain_input)
                current = parse_manual_domains(st.session_state["targets_text"])
                merged = current + [d for d in added if d not in current]
                st.session_state["targets_text"] = "\n".join(merged)
                st.success(f"Adicionado: {', '.join(added)}")

        target_domains = parse_manual_domains(st.session_state["targets_text"])
        st.caption(f"**{len(target_domains)} domínios** na lista")

        with st.expander("📝 Editar lista de alvos", expanded=False):
            edited_text = st.text_area(
                "Um domínio por linha",
                value=st.session_state["targets_text"],
                height=170,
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

        with st.expander("⚙️ Parâmetros de varredura", expanded=False):
            subdomain_limit = st.slider("Limite de subdomínios (crt.sh)", min_value=3, max_value=25, value=12)
            max_workers = st.slider("Threads paralelas", min_value=1, max_value=20, value=10)
            timeout_sec = st.slider("Timeout TLS (s)", min_value=2.0, max_value=15.0, value=5.0, step=0.5)

        run_batch_audit = st.button("🚀 Auditar Lista ao Vivo", type="secondary", width="stretch")
        run_demo = st.button("🧪 Carregar Demo Superfície", type="secondary", width="stretch")

        st.divider()
        st.caption(
            "🟢 **0–20** Pronto / Híbrido PQC\n\n"
            "🟠 **50–79** Risco Alto (TLS 1.3 Clássico)\n\n"
            "🔴 **80–100** Crítico (TLS ≤ 1.2 / RSA ≤ 2048)"
        )

    # ------------------------------------------------------------------
    # EXECUÇÃO: SUPERFÍCIE COMPLETA (crt.sh -> TLS)
    # ------------------------------------------------------------------
    if run_surface_audit:
        clean_root = normalize_root_domain(surface_root_input)
        if not clean_root or "." not in clean_root:
            st.sidebar.error("Informe um domínio raiz válido (ex.: usp.br, caixa.gov.br).")
        else:
            progress_bar = st.progress(0.0, text=f"Consultando Certificate Transparency (crt.sh) para {clean_root}...")
            discovered = discover_subdomains(clean_root, limit=subdomain_limit, timeout=8.0)

            def _on_surface_progress(done: int, total: int, domain: str) -> None:
                pct = done / total if total else 1.0
                progress_bar.progress(pct, text=f"Auditando superfície ({done}/{total}) · {domain}")

            raw_results = scan_batch(
                discovered,
                max_workers=max_workers,
                timeout=timeout_sec,
                show_progress=False,
                progress_callback=_on_surface_progress,
            )
            progress_bar.empty()

            st.session_state["audit_df"] = analyze_results(raw_results, root_domain=clean_root)
            st.session_state["audit_mode_label"] = f"SUPERFÍCIE · {clean_root.upper()}"
            st.session_state["audit_timestamp"] = datetime.now(timezone.utc).strftime("%H:%M UTC")

    # ------------------------------------------------------------------
    # EXECUÇÃO: LISTA EM LOTE OU DEMO
    # ------------------------------------------------------------------
    if run_batch_audit:
        if not target_domains:
            st.sidebar.error("Adicione ao menos 1 domínio válido.")
        else:
            progress_bar = st.progress(0.0, text="Iniciando auditoria TLS/443 em lote...")

            def _on_batch_progress(done: int, total: int, domain: str) -> None:
                progress_bar.progress(done / total if total else 1.0, text=f"Auditando ({done}/{total}) · {domain}")

            raw_results = scan_batch(
                target_domains,
                max_workers=max_workers,
                timeout=timeout_sec,
                show_progress=False,
                progress_callback=_on_batch_progress,
            )
            progress_bar.empty()

            st.session_state["audit_df"] = analyze_results(raw_results)
            st.session_state["audit_mode_label"] = "LOTE AO VIVO · TLS/443"
            st.session_state["audit_timestamp"] = datetime.now(timezone.utc).strftime("%H:%M UTC")

    if run_demo:
        st.session_state["audit_df"] = analyze_results(
            get_demo_surface_dataset(),
            root_domain="banco-exemplo.com.br",
        )
        st.session_state["audit_mode_label"] = "DEMO SUPERFÍCIE OFFLINE"
        st.session_state["audit_timestamp"] = datetime.now(timezone.utc).strftime("%H:%M UTC")

    # ------------------------------------------------------------------
    # HEADER EXECUTIVO
    # ------------------------------------------------------------------
    status_label = st.session_state["audit_mode_label"]
    ts_label = f" · {st.session_state['audit_timestamp']}" if st.session_state["audit_timestamp"] else ""
    st.markdown(
        f"""
        <div class="qr-header">
            <div>
                <h1 class="qr-title">Quantum Radar <span class="qr-version">v2.0</span></h1>
                <p class="qr-sub">Auditoria passiva de superfície TLS, Certificate Transparency (crt.sh) e prontidão NIST PQC</p>
            </div>
            <div class="qr-status"><span class="qr-dot"></span>{status_label}{ts_label}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    df: pd.DataFrame | None = st.session_state["audit_df"]
    if df is None or df.empty:
        c1, c2 = st.columns(2)
        with c1:
            st.markdown(
                """
                <div class="qr-panel">
                    <div class="qr-panel-title">Auditoria de Superfície Completa (Novo na v2.0)</div>
                    Digite um domínio raiz na barra lateral (ex.: <span class="mono">usp.br</span>,
                    <span class="mono">caixa.gov.br</span> ou <span class="mono">btgpactual.com</span>)
                    para descobrir subdomínios ativos via <span class="mono">crt.sh</span> e comparar a proteção
                    da <b>Borda CDN</b> contra a <b>infraestrutura interna exposta</b>.
                </div>
                """,
                unsafe_allow_html=True,
            )
        with c2:
            st.markdown(
                """
                <div class="qr-panel">
                    <div class="qr-panel-title">Auditoria em Lote ou Demo</div>
                    Audite os 25 domínios reais de <span class="mono">data/targets.txt</span> em paralelo
                    ou carregue o <b>Demo Superfície</b> para explorar imediatamente o comparativo
                    <i>Ilusão de Borda</i> e todos os gráficos estatísticos.
                </div>
                """,
                unsafe_allow_html=True,
            )
        return

    metrics = compute_summary_metrics(df)
    surface_df = compare_surface_exposure(df)
    ok_df = df[df["status"] == "success"].copy()

    # ------------------------------------------------------------------
    # 4 CARDS KPI NO TOPO
    # ------------------------------------------------------------------
    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card(
            label="Ativos Auditados",
            value=f"{metrics['total_audited']}",
            subtitle=f"{metrics['successful_scans']} OK · {metrics['failed_scans']} erros",
            accent=COLORS["accent"],
        )
    with k2:
        vuln_pct = metrics["vulnerable_shor_pct"]
        vuln_accent = COLORS["critical"] if vuln_pct >= 50 else COLORS["high"] if vuln_pct >= 20 else COLORS["ready"]
        render_kpi_card(
            label="Expostos a HNDL (Sem ML-KEM)",
            value=f"{vuln_pct:.1f}%",
            subtitle=f"Certificados X.509 clássicos: {metrics['cert_classical_pct']:.1f}%",
            accent=vuln_accent,
        )
    with k3:
        mean_score = metrics["mean_risk_score"]
        score_accent = COLORS["critical"] if mean_score >= 80 else COLORS["high"] if mean_score >= 50 else COLORS["ready"]
        render_kpi_card(
            label="Score Médio PQC",
            value=f"{mean_score:.1f}",
            subtitle=f"Mediana: {metrics['median_risk_score']:.1f} · DP: ±{metrics['std_risk_score']:.1f}",
            accent=score_accent,
        )
    with k4:
        render_kpi_card(
            label="Latência Mediana TLS",
            value=f"{metrics['median_handshake_ms']:.1f} ms",
            subtitle=f"Média: {metrics['mean_handshake_ms']:.1f} ms",
            accent=COLORS["ready"],
        )

    st.markdown("<div style='height: 14px;'></div>", unsafe_allow_html=True)

    # ------------------------------------------------------------------
    # ABAS PRINCIPAIS
    # ------------------------------------------------------------------
    tab_intel, tab_table, tab_method = st.tabs(
        [
            "📊 Visão Executiva & Superfície",
            "🔎 Inventário & Migração NIST",
            "🛡️ Metodologia",
        ]
    )

    with tab_intel:
        if ok_df.empty:
            st.warning("Nenhum domínio respondeu com sucesso ao handshake TLS.")
        else:
            # Linha 1: Ilusão de Borda + Distribuição de Algoritmos
            r1c1, r1c2 = st.columns([1.3, 1])
            with r1c1:
                st.plotly_chart(build_edge_illusion_chart(surface_df), width="stretch")
            with r1c2:
                st.plotly_chart(build_key_distribution_chart(ok_df), width="stretch")

            if not surface_df.empty:
                surface_display = surface_df.rename(
                    columns={
                        "surface_tier": "Camada de Superfície",
                        "targets_count": "Alvos OK",
                        "pqc_adoption_pct": "Adoção ML-KEM (%)",
                        "mean_risk_score": "Score Médio PQC",
                        "median_handshake_ms": "Latência Mediana (ms)",
                    }
                )
                st.dataframe(surface_display, width="stretch", hide_index=True)

            # Linha 2: Ranking HNDL (com toggle Top 15 vs Todos)
            show_all_hndl = st.toggle(
                f"Exibir todos os {len(metrics['hndl_ranking'])} alvos no ranking HNDL",
                value=len(metrics["hndl_ranking"]) <= 15,
            )
            st.plotly_chart(
                build_hndl_ranking_chart(metrics["hndl_ranking"], show_all=show_all_hndl),
                width="stretch",
            )

            # Linha 3: Latência por Perfil + Dispersão Risco × Latência
            r3c1, r3c2 = st.columns(2)
            with r3c1:
                lat_mode = st.radio(
                    "Modo de latência",
                    options=["Boxplot", "Histograma"],
                    horizontal=True,
                    label_visibility="collapsed",
                )
                st.plotly_chart(build_latency_chart(ok_df, chart_mode=lat_mode), width="stretch")
            with r3c2:
                corr_val = metrics["latency_risk_correlation"]
                corr_label = (
                    f"Correlação de Pearson (Latência × Risco): r = {corr_val:+.3f}"
                    if corr_val is not None
                    else "Amostra insuficiente para correlação de Pearson"
                )
                st.caption(corr_label)
                st.plotly_chart(build_risk_latency_scatter(ok_df), width="stretch")

            if metrics["latency_by_algorithm"]:
                st.markdown("##### Telemetria de Latência por Perfil Criptográfico")
                lat_summary_df = pd.DataFrame.from_dict(metrics["latency_by_algorithm"], orient="index").reset_index()
                lat_summary_df.columns = ["Perfil Criptográfico", "Alvos", "Média (ms)", "Mediana (ms)", "P95 (ms)"]
                st.dataframe(lat_summary_df, width="stretch", hide_index=True)

    with tab_table:
        f1, f2, f3, f4 = st.columns([1.1, 1.1, 1.1, 1.2])
        all_tiers = sorted(df["surface_tier"].dropna().unique().tolist()) if "surface_tier" in df.columns else []
        all_levels = sorted(df["risk_level"].dropna().unique().tolist())
        all_keys = sorted(df["public_key_type"].fillna("N/A").unique().tolist())

        with f1:
            selected_tiers = st.multiselect("Camada", options=all_tiers, default=all_tiers)
        with f2:
            selected_levels = st.multiselect("Risco", options=all_levels, default=all_levels)
        with f3:
            selected_keys = st.multiselect("Chave X.509", options=all_keys, default=all_keys)
        with f4:
            search_query = st.text_input("Buscar domínio", placeholder="Ex.: vpn, api, gov.br...")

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
                "domain": st.column_config.TextColumn("Domínio", width="medium"),
                "surface_tier": st.column_config.TextColumn("Camada", width="medium"),
                "resolved_ip": st.column_config.TextColumn("IP / Borda", width="small"),
                "risk_score": st.column_config.ProgressColumn("Score PQC", min_value=0, max_value=100, format="%d"),
                "risk_level": st.column_config.TextColumn("Classificação", width="medium"),
                "hndl_exposure": st.column_config.TextColumn("HNDL", width="small"),
                "tls_version": st.column_config.TextColumn("TLS", width="small"),
                "key_exchange_group": st.column_config.TextColumn("KeyShare (KEM)", width="medium"),
                "public_key_type": st.column_config.TextColumn("Chave", width="small"),
                "public_key_bits": st.column_config.NumberColumn("Bits", format="%d"),
                "handshake_ms": st.column_config.NumberColumn("Handshake", format="%.1f ms"),
                "cert_days_remaining": st.column_config.NumberColumn("Expira", format="%d d"),
                "nist_recommendation": st.column_config.TextColumn("Recomendação NIST PQC", width="large"),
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
                label="⬇️ Exportar CSV",
                data=csv_bytes,
                file_name=f"quantum_radar_v2_{timestamp_slug}.csv",
                mime="text/csv",
                width="stretch",
            )
        with exp2:
            st.download_button(
                label="⬇️ Exportar JSON",
                data=json_bytes,
                file_name=f"quantum_radar_v2_{timestamp_slug}.json",
                mime="application/json",
                width="stretch",
            )

        if not filtered_df.empty:
            st.markdown("---")
            selected_domain = st.selectbox("Inspecionar dossiê técnico individual", options=filtered_df["domain"].tolist())
            rec = filtered_df[filtered_df["domain"] == selected_domain].iloc[0]
            badge_color = RISK_COLOR_MAP.get(str(rec["risk_level"]), COLORS["muted"])
            score_disp = "N/A" if pd.isna(rec["risk_score"]) else f"{int(rec['risk_score'])}/100"
            issuer_val = rec.get("cert_issuer") if "cert_issuer" in rec else None
            source_val = rec.get("key_exchange_source") if "key_exchange_source" in rec else None
            st.markdown(
                f"""
                <div class="qr-panel">
                    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
                        <div class="mono" style="font-size:1.0rem; font-weight:600; color:#F3F6FA;">
                            {rec['domain']} <span style="color:#8B949E; font-size:0.84rem;">({rec['resolved_ip'] or 'N/A'})</span>
                        </div>
                        <span class="qr-badge" style="background:{badge_color}1F; color:{badge_color}; border:1px solid {badge_color}66;">
                            {rec['risk_level']} · Score {score_disp}
                        </span>
                    </div>
                    <p style="margin-top:10px; color:#C9D1D9; font-size:0.87rem; line-height:1.65;">
                        <b>Camada:</b> {rec['surface_tier']}<br>
                        <b>TLS:</b> <span class="mono">{rec['tls_version'] or 'N/A'}</span> ·
                        <b>KeyShare:</b> <span class="mono">{rec['key_exchange_group'] or 'N/A'}</span>
                        <span style="color:#8B949E;">({source_val or 'N/A'})</span><br>
                        <b>Certificado:</b> <span class="mono">{rec['public_key_type'] or 'N/A'}-{int(rec['public_key_bits']) if pd.notna(rec['public_key_bits']) else 'N/A'}</span> ·
                        <b>Emissor CA:</b> <span class="mono">{issuer_val or 'N/A'}</span> ·
                        <b>Exposição HNDL:</b> <b>{rec['hndl_exposure']}</b>
                    </p>
                    <p style="margin-top:8px; padding:10px 14px; border-left:2px solid #10B981; background:#0B0E14; border-radius:4px; font-size:0.86rem; color:#C9D1D9;">
                        <b>Recomendação NIST PQC:</b> {rec['nist_recommendation']}
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )

    with tab_method:
        m1, m2 = st.columns(2)
        with m1:
            st.markdown(
                """
                <div class="qr-panel">
                    <div class="qr-panel-title">Ilusão de Borda (CDN vs. Infraestrutura Interna)</div>
                    <p style="color:#C9D1D9; font-size:0.88rem; line-height:1.6;">
                        Domínios principais protegidos por CDNs modernas (Cloudflare, Akamai, Azure Front Door)
                        frequentemente já exibem troca de chaves híbrida <span class="mono">ML-KEM-768</span> na vitrine.
                        Contudo, subdomínios descobertos passivamente via <b>Certificate Transparency</b>
                        (<span class="mono">crt.sh</span>) — como <span class="mono">vpn.*</span>, <span class="mono">mail.*</span>,
                        <span class="mono">hml.*</span> e <span class="mono">api.*</span> — muitas vezes apontam direto
                        para servidores legados em <span class="mono">TLS 1.2</span> e <span class="mono">RSA-2048</span>.
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with m2:
            st.markdown(
                """
                <div class="qr-panel">
                    <div class="qr-panel-title">Padrões Oficiais NIST PQC</div>
                    <ul style="color:#C9D1D9; font-size:0.88rem; line-height:1.65; padding-left:18px; margin:0;">
                        <li><b>FIPS 203 (<span class="mono">ML-KEM</span>):</b> Encapsulamento de chaves (substitui ECDH/X25519).</li>
                        <li><b>FIPS 204 (<span class="mono">ML-DSA</span>):</b> Assinaturas digitais de certificados X.509.</li>
                        <li><b>FIPS 205 (<span class="mono">SLH-DSA</span>):</b> Assinaturas baseadas em hash para raízes de longo prazo.</li>
                    </ul>
                </div>
                """,
                unsafe_allow_html=True,
            )

        rubric_df = pd.DataFrame(
            [
                {
                    "Classificação": "🟢 Pronto / Híbrido PQC",
                    "Score": "0 – 20",
                    "Critérios": "Negociação real verificada de grupo híbrido PQC (ex.: X25519MLKEM768 / SecP256r1MLKEM768).",
                    "Exposição HNDL": "Baixa (Mitigada)",
                },
                {
                    "Classificação": "🟠 Alto",
                    "Score": "50 – 79",
                    "Critérios": "TLS 1.3 com troca de chaves clássica (X25519 / P-256) e certificado tradicional.",
                    "Exposição HNDL": "Alta",
                },
                {
                    "Classificação": "🔴 Crítico",
                    "Score": "80 – 100",
                    "Critérios": "TLS 1.2 ou inferior, chaves RSA ≤ 2048 bits sem troca híbrida PQC.",
                    "Exposição HNDL": "Crítica",
                },
            ]
        )
        st.dataframe(rubric_df, width="stretch", hide_index=True)


if __name__ == "__main__":
    main()
