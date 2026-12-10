"""Coletor TLS concorrente para auditoria passiva de prontidão pós-quântica (PQC).

Executa handshakes TLS padrão na porta 443, mede a latência exata em milissegundos,
inspeciona o grupo de troca de chaves negociado via sondagem passiva RFC 8446
(extensão TLS 1.3 `key_share` em ServerHello/HelloRetryRequest) e extrai metadados
do certificado X.509 com a biblioteca `cryptography`.

Importante (Prevenção de Falsos Positivos):
- O módulo `ssl` padrão do Python não expõe diretamente o grupo KeyShare negociado.
- Por isso, o scanner realiza uma sondagem binária RFC 8446 para ler o código IANA
  real de 2 bytes retornado pelo servidor (ex.: `0x11EC` = `X25519MLKEM768`,
  `0x11EB` = `SecP256r1MLKEM768`, `0x001D` = `X25519`, `0x0017` = `P-256`).
- Quando o grupo não é retornado pela sondagem (ou em conexões TLS 1.2), o campo
  é explicitamente marcado como clássico/não exposto — nunca assumindo PQC por padrão.
"""

from __future__ import annotations

import concurrent.futures
import os
import socket
import ssl
import struct
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# Mapeamento IANA de NamedGroups TLS 1.3 (Clássicos e Pós-Quânticos / Híbridos)
TLS_NAMED_GROUPS: Dict[int, str] = {
    0x0017: "P-256 (secp256r1)",
    0x0018: "P-384 (secp384r1)",
    0x0019: "P-521 (secp521r1)",
    0x001D: "X25519",
    0x001E: "X448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
    # Padrões Pós-Quânticos / Híbridos (NIST FIPS 203 ML-KEM & Drafts Kyber)
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
    0x639A: "X25519Kyber512Draft00",
    0xFE30: "X25519Kyber768Draft00-Old",
    0xFE31: "P256Kyber768Draft00",
}

# Grupos anunciados no ClientHello RFC 8446 para auditar suporte real a PQC
PROBE_SUPPORTED_GROUPS: List[int] = [
    0x11EC,  # X25519MLKEM768 (IANA / NIST FIPS 203)
    0x11EB,  # SecP256r1MLKEM768
    0x11ED,  # SecP384r1MLKEM1024
    0x6399,  # X25519Kyber768Draft00
    0x001D,  # X25519
    0x0017,  # secp256r1 (P-256)
    0x0018,  # secp384r1 (P-384)
]

# Magic random de HelloRetryRequest definido na RFC 8446 Seção 4.1.3
HELLO_RETRY_REQUEST_RANDOM: bytes = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)

UNEXPOSED_KEY_EXCHANGE_LABEL = "Clássico / Não exposto pelo cliente TLS"


def normalize_domain(raw_domain: str) -> str:
    """Normaliza uma string de domínio removendo protocolo, caminhos e portas."""
    cleaned = raw_domain.strip().lower()
    if not cleaned:
        return ""
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        cleaned = parsed.hostname or ""
    else:
        cleaned = cleaned.split("/")[0].split(":")[0]
    return cleaned.strip(".")


def load_targets(filepath: str | Path) -> List[str]:
    """Carrega e normaliza domínios únicos a partir de um arquivo texto."""
    path = Path(filepath)
    if not path.exists():
        raise FileNotFoundError(f"Arquivo de alvos não encontrado: {path}")

    domains: List[str] = []
    seen: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        domain = normalize_domain(line)
        if domain and domain not in seen:
            seen.add(domain)
            domains.append(domain)
    return domains


def _build_tls13_client_hello(
    domain: str,
    groups: List[int],
    include_x25519_key_share: bool = False,
) -> bytes:
    """Constrói um pacote TLS 1.3 ClientHello RFC 8446 válido para sondagem de grupo KEM."""
    client_random = os.urandom(32)
    session_id = os.urandom(32)

    cipher_suites = [
        0x1301,  # TLS_AES_128_GCM_SHA256
        0x1302,  # TLS_AES_256_GCM_SHA384
        0x1303,  # TLS_CHACHA20_POLY1305_SHA256
        0xC02F,  # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xC02B,  # TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    ]
    ciphers_bytes = b"".join(struct.pack("!H", c) for c in cipher_suites)

    extensions = bytearray()

    # 1. SNI (Server Name Indication - 0x0000)
    host_bytes = domain.encode("idna")
    sni_entry = b"\x00" + struct.pack("!H", len(host_bytes)) + host_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    extensions += struct.pack("!HH", 0x0000, len(sni_list)) + sni_list

    # 2. Supported Versions (0x002b): TLS 1.3 (0x0304) e TLS 1.2 (0x0303)
    versions_data = b"\x04\x03\x04\x03\x03"
    extensions += struct.pack("!HH", 0x002B, len(versions_data)) + versions_data

    # 3. Supported Groups (0x000a)
    groups_payload = b"".join(struct.pack("!H", g) for g in groups)
    groups_ext = struct.pack("!H", len(groups_payload)) + groups_payload
    extensions += struct.pack("!HH", 0x000A, len(groups_ext)) + groups_ext

    # 4. Signature Algorithms (0x000d)
    sig_algs = [0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0807, 0x0401, 0x0501]
    sig_payload = b"".join(struct.pack("!H", s) for s in sig_algs)
    sig_ext = struct.pack("!H", len(sig_payload)) + sig_payload
    extensions += struct.pack("!HH", 0x000D, len(sig_ext)) + sig_ext

    # 5. Key Share (0x0033)
    if include_x25519_key_share:
        pub_bytes = X25519PrivateKey.generate().public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        ks_entry = struct.pack("!HH", 0x001D, len(pub_bytes)) + pub_bytes
        ks_ext = struct.pack("!H", len(ks_entry)) + ks_entry
    else:
        ks_ext = struct.pack("!H", 0)
    extensions += struct.pack("!HH", 0x0033, len(ks_ext)) + ks_ext

    # 6. PSK Key Exchange Modes (0x002d)
    extensions += struct.pack("!HH", 0x002D, 2) + b"\x01\x01"

    body = bytearray()
    body += b"\x03\x03"  # legacy_version = TLS 1.2
    body += client_random
    body += struct.pack("!B", len(session_id)) + session_id
    body += struct.pack("!H", len(ciphers_bytes)) + ciphers_bytes
    body += b"\x01\x00"  # compression_methods: null
    body += struct.pack("!H", len(extensions)) + extensions

    handshake = b"\x01" + len(body).to_bytes(3, "big") + bytes(body)
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """Lê exatamente `n` bytes de um socket ou retorna o que estiver disponível."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _parse_server_hello_group(handshake_payload: bytes) -> Tuple[Optional[str], bool]:
    """Extrai `(nome_do_grupo, is_hello_retry_request)` da extensão `key_share` (0x0033).

    Valida rigorosamente se a resposta é TLS 1.3 (via extensão `supported_versions` = 0x0304)
    e se o `group_id` retornado em `key_share` está presente no registro IANA conhecido.
    """
    if len(handshake_payload) < 38 or handshake_payload[0] != 0x02:
        return None, False

    offset = 4
    server_random = handshake_payload[offset + 2 : offset + 34]
    is_hrr = server_random == HELLO_RETRY_REQUEST_RANDOM
    offset += 34

    if offset >= len(handshake_payload):
        return None, is_hrr
    sid_len = handshake_payload[offset]
    offset += 1 + sid_len

    # cipher_suite (2) + legacy_compression_method (1)
    offset += 3
    if offset + 2 > len(handshake_payload):
        return None, is_hrr

    ext_total_len = struct.unpack("!H", handshake_payload[offset : offset + 2])[0]
    offset += 2
    ext_end = min(len(handshake_payload), offset + ext_total_len)

    negotiated_tls13 = False
    selected_group: Optional[str] = None

    while offset + 4 <= ext_end:
        ext_type, ext_len = struct.unpack("!HH", handshake_payload[offset : offset + 4])
        offset += 4
        ext_data = handshake_payload[offset : offset + ext_len]
        offset += ext_len

        if ext_type == 0x002B and len(ext_data) == 2:
            # supported_versions == 0x0304 (TLS 1.3)
            negotiated_tls13 = ext_data == b"\x03\x04"
        elif ext_type == 0x0033 and len(ext_data) >= 2:
            group_id = struct.unpack("!H", ext_data[:2])[0]
            if group_id in TLS_NAMED_GROUPS:
                selected_group = TLS_NAMED_GROUPS[group_id]

    if not negotiated_tls13:
        return None, is_hrr

    return selected_group, is_hrr


def _probe_key_exchange_group(domain: str, timeout: float) -> Tuple[Optional[str], str]:
    """Sonda passivamente o grupo KeyShare TLS 1.3 real retornado pelo servidor.

    Retorna `(grupo, origem_deteccao)`. Nunca marca PQC sem evidência binária explícita
    do código IANA na extensão `key_share` (0x0033) de uma resposta TLS 1.3.
    """
    probe_timeout = min(timeout, 3.0)
    for include_x25519 in (False, True):
        try:
            with socket.create_connection((domain, 443), timeout=probe_timeout) as raw_sock:
                raw_sock.settimeout(probe_timeout)
                client_hello = _build_tls13_client_hello(
                    domain=domain,
                    groups=PROBE_SUPPORTED_GROUPS,
                    include_x25519_key_share=include_x25519,
                )
                raw_sock.sendall(client_hello)

                header = _recv_exact(raw_sock, 5)
                if len(header) < 5 or header[0] != 0x16:
                    continue

                record_len = struct.unpack("!H", header[3:5])[0]
                payload = _recv_exact(raw_sock, record_len)
                group, is_hrr = _parse_server_hello_group(payload)
                if group:
                    source = "TLS 1.3 HRR KeyShare (RFC 8446)" if is_hrr else "TLS 1.3 ServerHello KeyShare"
                    return group, source
        except (OSError, struct.error):
            continue
    return None, "Não exposto pelo cliente TLS"


def _infer_key_exchange_fallback(
    tls_version: Optional[str],
    cipher_suite: Optional[str],
    public_key_type: str,
) -> Tuple[str, str]:
    """Fallback conservador quando o grupo KeyShare não é exposto (nunca gera falso positivo PQC)."""
    cipher = (cipher_suite or "").upper()
    version = tls_version or ""

    if version == "TLSv1.3":
        return UNEXPOSED_KEY_EXCHANGE_LABEL, "Fallback conservador (KeyShare não exposto)"
    if "ECDHE" in cipher:
        return "ECDHE (Clássico)", "Inferido da Cipher Suite TLS 1.2"
    if "DHE" in cipher:
        return "DHE (Clássico)", "Inferido da Cipher Suite TLS 1.2"
    if version.startswith("TLSv1.2") or version.startswith("TLSv1.1") or version.startswith("TLSv1.0"):
        label = "RSA Key Exchange" if public_key_type == "RSA" else UNEXPOSED_KEY_EXCHANGE_LABEL
        return label, "Inferido da Cipher Suite TLS"
    return UNEXPOSED_KEY_EXCHANGE_LABEL, "Não exposto pelo cliente TLS"


def _extract_public_key_info(cert: x509.Certificate) -> Tuple[str, int]:
    """Extrai o tipo e o tamanho em bits da chave pública de um certificado X.509."""
    pub_key = cert.public_key()
    if isinstance(pub_key, rsa.RSAPublicKey):
        return "RSA", int(pub_key.key_size)
    if isinstance(pub_key, ec.EllipticCurvePublicKey):
        return "ECDSA", int(pub_key.key_size)
    if isinstance(pub_key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(pub_key, ed448.Ed448PublicKey):
        return "Ed448", 448
    if isinstance(pub_key, dsa.DSAPublicKey):
        return "DSA", int(pub_key.key_size)
    return type(pub_key).__name__, 0


def _extract_signature_algorithm(cert: x509.Certificate) -> str:
    """Retorna o nome legível do algoritmo de assinatura do certificado X.509."""
    oid = cert.signature_algorithm_oid
    name = getattr(oid, "_name", None)
    if name and name != "Unknown OID":
        return str(name)
    return str(oid.dotted_string)


def _extract_cert_issuer(cert: x509.Certificate) -> str:
    """Extrai a organização ou Common Name da Autoridade Certificadora (CA)."""
    for oid in (x509.oid.NameOID.ORGANIZATION_NAME, x509.oid.NameOID.COMMON_NAME):
        attrs = cert.issuer.get_attributes_for_oid(oid)
        if attrs:
            return str(attrs[0].value)
    return "Desconhecido"


def _extract_cert_days_remaining(cert: x509.Certificate) -> int:
    """Calcula a quantidade de dias restantes até a expiração do certificado."""
    now = datetime.now(timezone.utc)
    not_after = getattr(cert, "not_valid_after_utc", None)
    if not_after is None:
        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
    delta = not_after - now
    return int(delta.days)


def _error_result(domain: str, message: str) -> Dict[str, Any]:
    """Padroniza o dicionário de retorno para falhas de conexão ou handshake."""
    return {
        "domain": domain,
        "resolved_ip": None,
        "status": "error",
        "error_message": message[:140],
        "tls_version": None,
        "cipher_suite": None,
        "key_exchange_group": None,
        "key_exchange_source": None,
        "cert_sig_algorithm": None,
        "cert_issuer": None,
        "public_key_type": None,
        "public_key_bits": None,
        "handshake_ms": None,
        "cert_days_remaining": None,
    }


def scan_domain(domain: str, timeout: float = 5.0) -> Dict[str, Any]:
    """Audita um domínio via conexão TLS na porta 443 e retorna telemetria criptográfica.

    Args:
        domain: Nome do domínio alvo (ex.: ``"cloudflare.com"``).
        timeout: Tempo limite de conexão/handshake em segundos.

    Returns:
        Dicionário estruturado contendo IP resolvido, versão TLS, cipher suite,
        grupo KeyShare verificado, detalhes do certificado X.509, latência em ms
        e dias até expiração.
    """
    clean_domain = normalize_domain(domain)
    if not clean_domain:
        return _error_result(domain, "Domínio inválido ou vazio")

    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED

    try:
        with socket.create_connection((clean_domain, 443), timeout=timeout) as sock:
            sock.settimeout(timeout)
            resolved_ip = sock.getpeername()[0]
            with context.wrap_socket(
                sock,
                server_hostname=clean_domain,
                do_handshake_on_connect=False,
            ) as ssock:
                t0 = time.perf_counter()
                ssock.do_handshake()
                handshake_ms = round((time.perf_counter() - t0) * 1000.0, 2)

                tls_version = ssock.version() or "Unknown"
                cipher_tuple = ssock.cipher()
                cipher_suite = cipher_tuple[0] if cipher_tuple else "Unknown"
                der_cert = ssock.getpeercert(binary_form=True)

        if not der_cert:
            return _error_result(clean_domain, "Certificado X.509 não retornado pelo servidor")

        cert = x509.load_der_x509_certificate(der_cert)
        public_key_type, public_key_bits = _extract_public_key_info(cert)
        cert_sig_algorithm = _extract_signature_algorithm(cert)
        cert_issuer = _extract_cert_issuer(cert)
        cert_days_remaining = _extract_cert_days_remaining(cert)

        # Sondagem rigorosa do grupo KeyShare (sem jamais assumir PQC por ser TLS 1.3)
        probed_group: Optional[str] = None
        probe_source = ""
        if tls_version == "TLSv1.3":
            probed_group, probe_source = _probe_key_exchange_group(clean_domain, timeout=timeout)

        if probed_group:
            key_exchange_group = probed_group
            key_exchange_source = probe_source
        else:
            key_exchange_group, key_exchange_source = _infer_key_exchange_fallback(
                tls_version=tls_version,
                cipher_suite=cipher_suite,
                public_key_type=public_key_type,
            )

        return {
            "domain": clean_domain,
            "resolved_ip": resolved_ip,
            "status": "success",
            "error_message": "",
            "tls_version": tls_version,
            "cipher_suite": cipher_suite,
            "key_exchange_group": key_exchange_group,
            "key_exchange_source": key_exchange_source,
            "cert_sig_algorithm": cert_sig_algorithm,
            "cert_issuer": cert_issuer,
            "public_key_type": public_key_type,
            "public_key_bits": public_key_bits,
            "handshake_ms": handshake_ms,
            "cert_days_remaining": cert_days_remaining,
        }

    except socket.gaierror:
        return _error_result(clean_domain, "Falha na resolução DNS")
    except socket.timeout:
        return _error_result(clean_domain, f"Timeout após {timeout:.1f}s")
    except ssl.SSLCertVerificationError as exc:
        return _error_result(clean_domain, f"Certificado inválido: {exc.verify_message}")
    except ssl.SSLError as exc:
        reason = getattr(exc, "reason", None) or str(exc)
        return _error_result(clean_domain, f"Erro TLS: {reason}")
    except ConnectionRefusedError:
        return _error_result(clean_domain, "Conexão recusada na porta 443")
    except OSError as exc:
        return _error_result(clean_domain, f"Erro de rede: {exc}")


def _print_progress_bar(completed: int, total: int, last_domain: str, width: int = 28) -> None:
    """Renderiza uma barra de progresso compacta no terminal."""
    ratio = completed / total if total else 1.0
    filled = int(width * ratio)
    bar = "█" * filled + "░" * (width - filled)
    sys.stdout.write(f"\r[Quantum Radar] |{bar}| {completed}/{total} ({ratio * 100:5.1f}%) • {last_domain:<28}")
    sys.stdout.flush()
    if completed == total:
        sys.stdout.write("\n")


def scan_batch(
    domains: List[str],
    max_workers: int = 10,
    timeout: float = 5.0,
    show_progress: bool = True,
    progress_callback: Optional[Callable[[int, int, str], None]] = None,
) -> List[Dict[str, Any]]:
    """Varre uma lista de domínios em paralelo preservando a ordem original."""
    cleaned_domains = [normalize_domain(d) for d in domains if normalize_domain(d)]
    total = len(cleaned_domains)
    if total == 0:
        return []

    results_by_index: Dict[int, Dict[str, Any]] = {}
    completed = 0
    workers = max(1, min(max_workers, total))

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        future_to_meta = {
            executor.submit(scan_domain, domain, timeout): (idx, domain)
            for idx, domain in enumerate(cleaned_domains)
        }

        for future in concurrent.futures.as_completed(future_to_meta):
            idx, domain = future_to_meta[future]
            try:
                result = future.result()
            except Exception as exc:  # pragma: no cover - rede imprevisível
                result = _error_result(domain, f"Erro inesperado: {exc}")

            results_by_index[idx] = result
            completed += 1

            if show_progress:
                _print_progress_bar(completed, total, domain)
            if progress_callback is not None:
                progress_callback(completed, total, domain)

    return [results_by_index[i] for i in range(total)]


if __name__ == "__main__":
    default_targets_path = Path(__file__).resolve().parent.parent / "data" / "targets.txt"
    targets = load_targets(default_targets_path)
    print(f"Iniciando auditoria TLS/PQC em {len(targets)} domínios...\n")
    batch_results = scan_batch(targets, max_workers=10, timeout=5.0, show_progress=True)
    ok_count = sum(1 for r in batch_results if r["status"] == "success")
    print(f"\nConcluído: {ok_count}/{len(batch_results)} domínios auditados com sucesso.")
    for item in batch_results:
        if item["status"] == "success":
            print(
                f"  ✓ {item['domain']:<22} | {item['tls_version']:<7} | "
                f"{str(item['key_exchange_group']):<28} | "
                f"{item['public_key_type']}-{item['public_key_bits']:<4} | "
                f"{item['handshake_ms']:>6.1f} ms"
            )
        else:
            print(f"  ✗ {item['domain']:<22} | ERRO: {item['error_message']}")
