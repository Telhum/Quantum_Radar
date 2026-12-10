"""Testes unitários com mocks para descoberta passiva via crt.sh (src/subdomain_discovery.py)."""

from __future__ import annotations

import io
import json
import sys
import urllib.error
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.subdomain_discovery import discover_subdomains, normalize_root_domain


def _mock_urlopen_json(payload: List[Dict[str, Any]]) -> MagicMock:
    """Cria um context manager mock compatível com `urllib.request.urlopen`."""
    raw = json.dumps(payload).encode("utf-8")
    response = MagicMock()
    response.status = 200
    response.read.return_value = raw
    response.__enter__.return_value = response
    response.__exit__.return_value = False
    return response


def test_normalize_root_domain_strips_scheme_and_www() -> None:
    """Garante normalização limpa de URLs e remoção do prefixo www."""
    assert normalize_root_domain("https://www.usp.br/portal/") == "usp.br"
    assert normalize_root_domain("  WWW.CAIXA.GOV.BR  ") == "caixa.gov.br"


def test_discover_subdomains_parses_crt_sh_prioritizes_and_filters_dns() -> None:
    """Valida remoção de wildcards, deduplicação, priorização operacional e filtro DNS."""
    crt_payload = [
        {
            "id": 1001,
            "entry_timestamp": "2026-01-10T10:00:00",
            "name_value": "*.exemplo.gov.br\nblog.exemplo.gov.br",
        },
        {
            "id": 1002,
            "entry_timestamp": "2026-02-15T12:00:00",
            "name_value": "*.api.exemplo.gov.br\nvpn.exemplo.gov.br\nmail.exemplo.gov.br",
        },
        {
            "id": 1003,
            "entry_timestamp": "2026-03-20T15:00:00",
            "name_value": "morto.exemplo.gov.br\nhml.exemplo.gov.br\noutro-dominio.com",
        },
        {
            "id": 1004,
            "entry_timestamp": "2026-04-01T08:00:00",
            "name_value": "api.exemplo.gov.br\nportal.exemplo.gov.br",
        },
    ]

    active_hosts = {
        "api.exemplo.gov.br": "10.0.0.1",
        "vpn.exemplo.gov.br": "10.0.0.2",
        "mail.exemplo.gov.br": "10.0.0.3",
        "portal.exemplo.gov.br": "10.0.0.4",
        "hml.exemplo.gov.br": "10.0.0.5",
        "blog.exemplo.gov.br": "10.0.0.6",
    }

    def fake_gethostbyname(host: str) -> str:
        if host in active_hosts:
            return active_hosts[host]
        raise OSError(f"NXDOMAIN: {host}")

    with (
        patch("src.subdomain_discovery.urllib.request.urlopen", return_value=_mock_urlopen_json(crt_payload)),
        patch("src.subdomain_discovery.socket.gethostbyname", side_effect=fake_gethostbyname),
    ):
        found = discover_subdomains("https://www.exemplo.gov.br", limit=4, timeout=5.0)

    # Domínio raiz sempre em primeiro + até 4 subdomínios ativos priorizados
    assert found[0] == "exemplo.gov.br"
    assert len(found) == 5  # root + 4 ativos
    assert "morto.exemplo.gov.br" not in found
    assert "outro-dominio.com" not in found
    assert not any(h.startswith("*.") for h in found)
    # Prefixos operacionais (api, vpn, mail, portal) devem preceder blog
    assert found[1:5] == [
        "api.exemplo.gov.br",
        "vpn.exemplo.gov.br",
        "mail.exemplo.gov.br",
        "portal.exemplo.gov.br",
    ]


def test_discover_subdomains_http_503_triggers_silent_dns_fallback() -> None:
    """Se o crt.sh retornar HTTP 503, deve ativar fallback silencioso filtrado por DNS ativo."""
    http_err = urllib.error.HTTPError(
        url="https://crt.sh/?q=%25.banco.com.br&output=json",
        code=503,
        msg="Service Unavailable",
        hdrs=None,  # type: ignore[arg-type]
        fp=io.BytesIO(b""),
    )

    active_fallback = {"www.banco.com.br", "api.banco.com.br", "vpn.banco.com.br"}

    def fake_gethostbyname(host: str) -> str:
        if host in active_fallback:
            return "198.51.100.10"
        raise OSError("NXDOMAIN")

    with (
        patch("src.subdomain_discovery.urllib.request.urlopen", side_effect=http_err),
        patch("src.subdomain_discovery.socket.gethostbyname", side_effect=fake_gethostbyname),
    ):
        found = discover_subdomains("banco.com.br", limit=12, timeout=2.0)

    assert found == [
        "banco.com.br",
        "www.banco.com.br",
        "api.banco.com.br",
        "vpn.banco.com.br",
    ]


def test_discover_subdomains_timeout_never_crashes() -> None:
    """Timeout no crt.sh não deve lançar exceção e retorna ao menos o domínio raiz."""
    with (
        patch("src.subdomain_discovery.urllib.request.urlopen", side_effect=TimeoutError("timed out")),
        patch("src.subdomain_discovery.socket.gethostbyname", side_effect=OSError("NXDOMAIN")),
    ):
        found = discover_subdomains("inexistente.exemplo.br", limit=10, timeout=1.0)

    assert found == ["inexistente.exemplo.br"]
