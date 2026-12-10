"""Descoberta passiva de superfície de ataque via Certificate Transparency Logs (crt.sh).

Mapeia subdomínios reais de um domínio raiz sem varredura ativa invasiva,
prioriza ativos operacionais críticos (`api.`, `vpn.`, `mail.`, `portal.`, `app.`,
`auth.`, `hml.`, `legado.`, `webmail.`), valida resolução DNS em paralelo e oferece
fallback resiliente caso o `crt.sh` esteja lento ou indisponível.
"""

from __future__ import annotations

import concurrent.futures
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Tuple

from src.scanner import normalize_domain

CRT_SH_URL_TEMPLATE = "https://crt.sh/?q=%25.{root_domain}&output=json"
USER_AGENT = "QuantumRadar/2.0 (Passive PQC Surface Intelligence; +https://github.com)"

# Prefixos operacionais priorizados por maior probabilidade de expor infraestrutura direta
PRIORITY_PREFIXES: Tuple[str, ...] = (
    "api.",
    "vpn.",
    "mail.",
    "portal.",
    "app.",
    "auth.",
    "hml.",
    "legado.",
    "webmail.",
)

# Prefixos usados em fallback silencioso se o crt.sh retornar erro/timeout
FALLBACK_PREFIXES: Tuple[str, ...] = (
    "www.",
    "api.",
    "mail.",
    "portal.",
    "vpn.",
)


def normalize_root_domain(raw_domain: str) -> str:
    """Normaliza o domínio raiz removendo protocolo, caminhos, porta e prefixo `www.`."""
    cleaned = normalize_domain(raw_domain)
    if cleaned.startswith("www.") and len(cleaned) > 4:
        cleaned = cleaned[4:]
    return cleaned


def _fetch_crt_sh_entries(root_domain: str, timeout: float = 8.0) -> List[Dict[str, Any]]:
    """Consulta a API pública JSON do crt.sh com User-Agent customizado."""
    encoded_domain = urllib.parse.quote(root_domain, safe="")
    url = CRT_SH_URL_TEMPLATE.format(root_domain=encoded_domain)
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
        },
        method="GET",
    )

    with urllib.request.urlopen(request, timeout=timeout) as response:
        status_code = getattr(response, "status", 200)
        if status_code != 200:
            raise urllib.error.HTTPError(url, status_code, "Unexpected status", response.headers, None)
        raw_body = response.read().decode("utf-8", errors="replace")

    payload = json.loads(raw_body)
    if not isinstance(payload, list):
        return []
    return [entry for entry in payload if isinstance(entry, dict)]


def _extract_and_rank_subdomains(
    entries: Sequence[Dict[str, Any]],
    root_domain: str,
) -> List[str]:
    """Extrai `name_value`, remove wildcards, deduplica e ordena por prioridade operacional e recência."""
    suffix = f".{root_domain}"
    # Mapeia subdomínio -> maior recência observada (id/timestamp)
    recency_map: Dict[str, Tuple[str, int]] = {}

    for entry in entries:
        raw_names = str(entry.get("name_value") or "")
        timestamp = str(entry.get("entry_timestamp") or entry.get("not_before") or "")
        entry_id = int(entry.get("id") or 0)

        for raw_line in raw_names.splitlines():
            candidate = raw_line.strip().lower().rstrip(".")
            if not candidate:
                continue

            # Remove wildcards (ex.: *.api.exemplo.com -> api.exemplo.com)
            while candidate.startswith("*."):
                candidate = candidate[2:]

            if not candidate or "*" in candidate or " " in candidate:
                continue

            # Mantém apenas subdomínios pertencentes ao domínio raiz (o próprio raiz é adicionado ao final)
            if candidate == root_domain or not candidate.endswith(suffix):
                continue

            prev = recency_map.get(candidate)
            current_rank = (timestamp, entry_id)
            if prev is None or current_rank > prev:
                recency_map[candidate] = current_rank

    def _priority_index(host: str) -> int:
        for idx, prefix in enumerate(PRIORITY_PREFIXES):
            if host.startswith(prefix):
                return idx
        return len(PRIORITY_PREFIXES)

    # Ordenação estável: primeiro por recência, trazendo prefixos operacionais ao topo
    by_recency = sorted(
        recency_map.keys(),
        key=lambda host: recency_map[host],
        reverse=True,
    )
    priority_hosts = sorted(
        [h for h in by_recency if _priority_index(h) < len(PRIORITY_PREFIXES)],
        key=lambda h: (_priority_index(h), -recency_map[h][1]),
    )
    other_hosts = [h for h in by_recency if _priority_index(h) >= len(PRIORITY_PREFIXES)]
    return priority_hosts + other_hosts


def _resolve_dns_host(host: str) -> Optional[str]:
    """Retorna o hostname se possuir registro DNS ativo, ou ``None`` caso contrário."""
    try:
        socket.gethostbyname(host)
        return host
    except OSError:
        return None


def _filter_active_dns(
    candidates: Sequence[str],
    limit: int,
    max_workers: int = 12,
) -> List[str]:
    """Valida resolução DNS em paralelo preservando a ordem de prioridade."""
    if not candidates or limit <= 0:
        return []

    # Limita o pool sondado para manter resposta rápida em domínios muito grandes
    probe_pool = list(candidates[: max(limit * 4, 36)])
    workers = max(1, min(max_workers, len(probe_pool)))

    active_set: set[str] = set()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(_resolve_dns_host, host): host for host in probe_pool}
        for future in concurrent.futures.as_completed(futures):
            try:
                resolved = future.result()
                if resolved:
                    active_set.add(resolved)
            except Exception:  # pragma: no cover - proteção defensiva
                continue

    active_ordered = [host for host in probe_pool if host in active_set]
    return active_ordered[:limit]


def discover_subdomains(
    root_domain: str,
    limit: int = 12,
    timeout: float = 8.0,
) -> List[str]:
    """Descobre subdomínios ativos de um domínio raiz via Certificate Transparency (`crt.sh`).

    Args:
        root_domain: Domínio raiz alvo (ex.: ``"usp.br"``, ``"caixa.gov.br"``).
        limit: Quantidade máxima de subdomínios ativos retornados além do domínio raiz.
        timeout: Tempo limite em segundos para consulta ao `crt.sh`.

    Returns:
        Lista contendo o ``root_domain`` seguido de até ``limit`` subdomínios com DNS ativo.
    """
    clean_root = normalize_root_domain(root_domain)
    if not clean_root:
        return []

    candidates: List[str] = []
    try:
        entries = _fetch_crt_sh_entries(clean_root, timeout=timeout)
        candidates = _extract_and_rank_subdomains(entries, clean_root)
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, json.JSONDecodeError, ValueError):
        candidates = []

    # Fallback silencioso quando crt.sh falhar (HTTP 429/503/Timeout) ou não retornar subdomínios
    if not candidates:
        candidates = [f"{prefix}{clean_root}" for prefix in FALLBACK_PREFIXES]

    active_subdomains = _filter_active_dns(candidates, limit=max(0, limit))

    result: List[str] = [clean_root]
    for sub in active_subdomains:
        if sub != clean_root and sub not in result:
            result.append(sub)
    return result
