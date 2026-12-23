"""TLS protocol, CA verification, expiry, and leaf public-key checks (TLS-01..TLS-06)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import socket
import ssl
from typing import TYPE_CHECKING
import warnings

if TYPE_CHECKING:
    from aegis_audit import AuditContext, CheckRegistry

REQUIRED_HOSTNAMES = ("localhost", "aegis.local")
MIN_VALIDITY_DAYS = 14
MIN_RSA_BITS = 2048

OID_RSA = "1.2.840.113549.1.1.1"
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
OID_ED25519 = "1.3.101.112"
OID_ED448 = "1.3.101.113"

EC_CURVES: dict[str, tuple[str, int, bool]] = {
    "1.2.840.10045.3.1.1": ("P-192", 192, False),
    "1.3.132.0.33": ("P-224", 224, False),
    "1.2.840.10045.3.1.7": ("P-256", 256, True),
    "1.3.132.0.34": ("P-384", 384, True),
    "1.3.132.0.35": ("P-521", 521, True),
}


@dataclass(frozen=True)
class TlsProbeOutcome:
    """Normalized outcome of a single TLS handshake attempt."""

    outcome: str  # "ok", "context_error", "refused", "cert_error", "unreachable", "client_unsupported", "inconclusive"
    detail: str
    protocol: str = ""
    cipher: str = ""
    cert_dict: dict[str, object] | None = None
    cert_der: bytes | None = None


def _read_tlv(data: bytes, offset: int) -> tuple[int, int, int, int]:
    if offset >= len(data):
        raise ValueError("truncated DER element")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("truncated DER length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise ValueError("indefinite DER length not supported")
    else:
        num_bytes = first & 0x7F
        if num_bytes > 4 or offset + num_bytes > len(data):
            raise ValueError("invalid DER length")
        length = int.from_bytes(data[offset : offset + num_bytes], "big")
        offset += num_bytes
    end = offset + length
    if end > len(data):
        raise ValueError("DER element exceeds buffer")
    return tag, offset, end, end


def _decode_oid(raw: bytes) -> str:
    if not raw:
        raise ValueError("empty OID")
    first = raw[0]
    if first < 40:
        parts = [0, first]
    elif first < 80:
        parts = [1, first - 40]
    else:
        parts = [2, first - 80]
    value = 0
    in_value = False
    for byte in raw[1:]:
        in_value = True
        value = (value << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            parts.append(value)
            value = 0
            in_value = False
    if in_value:
        raise ValueError("truncated OID")
    return ".".join(str(p) for p in parts)


def _parse_asn1_time(tag: int, raw: bytes) -> datetime:
    text = raw.decode("ascii")
    if tag == 0x17:
        if len(text) != 13 or not text.endswith("Z"):
            raise ValueError("unsupported UTCTime format")
        year = int(text[0:2])
        year = 2000 + year if year < 50 else 1900 + year
        return datetime(
            year, int(text[2:4]), int(text[4:6]), int(text[6:8]), int(text[8:10]), int(text[10:12]),
            tzinfo=timezone.utc,
        )
    if tag == 0x18:
        if len(text) != 15 or not text.endswith("Z"):
            raise ValueError("unsupported GeneralizedTime format")
        return datetime(
            int(text[0:4]), int(text[4:6]), int(text[6:8]), int(text[8:10]), int(text[10:12]), int(text[12:14]),
            tzinfo=timezone.utc,
        )
    raise ValueError(f"unexpected ASN.1 time tag 0x{tag:02x}")


def parse_leaf_cert_info(cert_der: bytes) -> dict[str, object]:
    """Parse leaf SPKI public-key metadata and validity dates directly from X.509 DER."""
    tag, cert_s, cert_e, _ = _read_tlv(cert_der, 0)
    if tag != 0x30:
        raise ValueError("certificate is not a DER SEQUENCE")

    tag, tbs_s, tbs_e, _ = _read_tlv(cert_der, cert_s)
    if tag != 0x30 or tbs_e > cert_e:
        raise ValueError("tbsCertificate is not a DER SEQUENCE")

    pos = tbs_s
    tag, _, _, next_pos = _read_tlv(cert_der, pos)
    if tag == 0xA0:
        pos = next_pos  # optional explicit [0] version
        tag, _, _, next_pos = _read_tlv(cert_der, pos)
    if tag != 0x02:
        raise ValueError("missing serialNumber")
    pos = next_pos

    for field_name in ("signature", "issuer"):
        tag, _, _, pos = _read_tlv(cert_der, pos)
        if tag != 0x30:
            raise ValueError(f"invalid {field_name}")

    tag, val_s, val_e, pos = _read_tlv(cert_der, pos)
    if tag != 0x30:
        raise ValueError("invalid validity")
    nb_tag, nb_s, nb_e, vpos = _read_tlv(cert_der, val_s)
    na_tag, na_s, na_e, vpos = _read_tlv(cert_der, vpos)
    if vpos > val_e:
        raise ValueError("truncated validity")
    not_before = _parse_asn1_time(nb_tag, cert_der[nb_s:nb_e])
    not_after = _parse_asn1_time(na_tag, cert_der[na_s:na_e])

    tag, _, _, pos = _read_tlv(cert_der, pos)
    if tag != 0x30:
        raise ValueError("invalid subject")

    tag, spki_s, spki_e, _ = _read_tlv(cert_der, pos)
    if tag != 0x30 or spki_e > tbs_e:
        raise ValueError("invalid subjectPublicKeyInfo")

    alg_tag, alg_s, alg_e, spki_pos = _read_tlv(cert_der, spki_s)
    if alg_tag != 0x30:
        raise ValueError("invalid SPKI algorithm")
    oid_tag, oid_s, oid_e, alg_pos = _read_tlv(cert_der, alg_s)
    if oid_tag != 0x06:
        raise ValueError("missing SPKI OID")
    alg_oid = _decode_oid(cert_der[oid_s:oid_e])

    param_oid = ""
    if alg_pos < alg_e:
        p_tag, p_s, p_e, _ = _read_tlv(cert_der, alg_pos)
        if p_tag == 0x06:
            param_oid = _decode_oid(cert_der[p_s:p_e])

    bs_tag, bs_s, bs_e, _ = _read_tlv(cert_der, spki_pos)
    if bs_tag != 0x03 or bs_e <= bs_s or bs_e > spki_e:
        raise ValueError("invalid subjectPublicKey BIT STRING")
    if cert_der[bs_s] != 0x00:
        raise ValueError("unsupported unused bits in subjectPublicKey")
    key_bytes = cert_der[bs_s + 1 : bs_e]

    key_type = f"oid:{alg_oid}"
    key_bits = 0
    curve = ""
    meets_policy = False
    if alg_oid == OID_RSA:
        r_tag, r_s, r_e, _ = _read_tlv(key_bytes, 0)
        if r_tag != 0x30:
            raise ValueError("invalid RSAPublicKey SEQUENCE")
        m_tag, m_s, m_e, _ = _read_tlv(key_bytes, r_s)
        if m_tag != 0x02 or m_e > r_e:
            raise ValueError("invalid RSA modulus")
        key_type = "RSA"
        key_bits = int.from_bytes(key_bytes[m_s:m_e], "big").bit_length()
        meets_policy = key_bits >= MIN_RSA_BITS
    elif alg_oid == OID_EC_PUBLIC_KEY:
        key_type = "EC"
        if param_oid in EC_CURVES:
            curve, key_bits, meets_policy = EC_CURVES[param_oid]
        else:
            curve = param_oid or "unknown"
            meets_policy = False
    elif alg_oid == OID_ED25519:
        key_type = "Ed25519"
        key_bits = 256
        meets_policy = True
    elif alg_oid == OID_ED448:
        key_type = "Ed448"
        key_bits = 448
        meets_policy = True

    return {
        "not_before": not_before,
        "not_after": not_after,
        "key_type": key_type,
        "key_bits": key_bits,
        "curve": curve,
        "meets_policy": meets_policy,
    }


def _classify_ssl_error(exc: ssl.SSLError, legacy_probe: bool) -> tuple[str, str]:
    reason = str(getattr(exc, "reason", "") or "")
    msg = str(exc)
    combined = f"{reason} {msg}".lower()
    if isinstance(exc, ssl.SSLCertVerificationError) or "certificate_verify_failed" in combined:
        return "cert_error", reason or "certificate verify failed"
    if legacy_probe and any(
        marker in combined
        for marker in ("no_protocols_available", "no protocols available", "no_ciphers_available", "no ciphers available")
    ):
        return "client_unsupported", reason or "client cannot offer requested legacy protocol"
    if isinstance(exc, ssl.SSLEOFError) or "eof occurred in violation of protocol" in combined or "unexpected_eof_while_reading" in combined:
        return "inconclusive", reason or "eof during handshake"
    if any(
        marker in combined
        for marker in (
            "tlsv1_alert_protocol_version",
            "tlsv1 alert protocol version",
        )
    ):
        return "refused", reason or "protocol version alert"
    return "inconclusive", reason or type(exc).__name__


def default_tls_probe(
    host: str,
    port: int,
    timeout: float,
    version_name: str,
    server_hostname: str,
    ca_path: str | None = None,
    verify: bool = True,
    legacy_ciphers: bool = False,
) -> TlsProbeOutcome:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        version_map = {
            "TLSv1.0": getattr(ssl.TLSVersion, "TLSv1", None),
            "TLSv1.1": getattr(ssl.TLSVersion, "TLSv1_1", None),
            "TLSv1.2": ssl.TLSVersion.TLSv1_2,
            "TLSv1.3": ssl.TLSVersion.TLSv1_3,
        }
    tls_version = version_map.get(version_name)
    if tls_version is None:
        return TlsProbeOutcome("client_unsupported", f"{version_name} unsupported by Python ssl")

    try:
        if verify:
            context = ssl.create_default_context(cafile=ca_path)
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED
        else:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        if legacy_ciphers or not verify:
            context.set_ciphers("DEFAULT:@SECLEVEL=0")
        context.minimum_version = tls_version
        context.maximum_version = tls_version
    except (ssl.SSLError, ValueError, OSError, NotImplementedError) as exc:
        if legacy_ciphers:
            return TlsProbeOutcome("client_unsupported", f"client cannot configure {version_name}: {type(exc).__name__}")
        return TlsProbeOutcome("context_error", f"invalid CA or TLS context: {type(exc).__name__}")

    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=server_hostname) as tls_sock:
                cipher_info = tls_sock.cipher()
                cipher_name = cipher_info[0] if cipher_info else ""
                cert_dict = tls_sock.getpeercert() if verify else None
                cert_der = tls_sock.getpeercert(binary_form=True)
                return TlsProbeOutcome(
                    outcome="ok",
                    detail="handshake succeeded",
                    protocol=tls_sock.version() or version_name,
                    cipher=cipher_name,
                    cert_dict=cert_dict,
                    cert_der=cert_der,
                )
    except ssl.SSLError as exc:
        kind, detail = _classify_ssl_error(exc, legacy_probe=legacy_ciphers)
        return TlsProbeOutcome(kind, detail)
    except (ConnectionRefusedError, TimeoutError) as exc:
        return TlsProbeOutcome("unreachable", type(exc).__name__)
    except OSError as exc:
        if exc.errno in (errno.ECONNREFUSED, errno.ETIMEDOUT, errno.ENETUNREACH, errno.EHOSTUNREACH):
            return TlsProbeOutcome("unreachable", f"os_error:{exc.errno}")
        return TlsProbeOutcome("unreachable", type(exc).__name__)


def _call_probe(
    ctx: AuditContext,
    version_name: str,
    server_hostname: str,
    verify: bool,
    legacy_ciphers: bool = False,
) -> TlsProbeOutcome:
    probe_fn = ctx.tls_probe or default_tls_probe
    ca_path = str(ctx.config.ca_path) if verify else None
    result = probe_fn(
        ctx.config.connect_host,
        ctx.config.https_port,
        ctx.config.http_timeout,
        version_name=version_name,
        server_hostname=server_hostname,
        ca_path=ca_path,
        verify=verify,
        legacy_ciphers=legacy_ciphers,
    )
    assert isinstance(result, TlsProbeOutcome)
    return result


def _ensure_modern_controls(ctx: AuditContext) -> None:
    if "modern_done" in ctx.tls_state:
        return
    cfg = ctx.config
    verify = not cfg.insecure
    host = "localhost" if cfg.target in ("localhost", "127.0.0.1", "::1") else cfg.target
    res12 = _call_probe(ctx, "TLSv1.2", server_hostname=host, verify=verify)
    res13 = _call_probe(ctx, "TLSv1.3", server_hostname=host, verify=verify)
    ctx.tls_state["TLSv1.2"] = res12
    ctx.tls_state["TLSv1.3"] = res13
    ctx.tls_state["modern_reachable"] = any(
        r.outcome == "ok" for r in (res12, res13)
    )
    for r in (res13, res12):
        if r.cert_der:
            ctx.tls_state.setdefault("leaf_der", r.cert_der)
        if r.cert_dict:
            ctx.tls_state.setdefault("leaf_dict", r.cert_dict)
    ctx.tls_state["modern_done"] = True


def _check_legacy(ctx: AuditContext, version_name: str) -> tuple[str, str]:
    _ensure_modern_controls(ctx)
    if not ctx.tls_state.get("modern_reachable"):
        if all(ctx.tls_state[v].outcome in ("client_unsupported", "context_error") for v in ("TLSv1.2", "TLSv1.3")):
            return "skip", "client cannot configure modern TLS controls"
        return "fail", "cannot confirm: TLS 1.2/1.3 endpoint unreachable or handshake failed"

    res = _call_probe(ctx, version_name, server_hostname="localhost", verify=False, legacy_ciphers=True)
    if res.outcome == "client_unsupported":
        return "skip", f"client cannot probe {version_name}: {res.detail}"
    if res.outcome == "inconclusive":
        return "skip", f"cannot confirm server refused {version_name}: {res.detail}"
    if res.outcome == "unreachable":
        return "fail", f"cannot confirm: {version_name} probe unreachable ({res.detail})"
    if res.outcome == "ok":
        return "fail", f"server accepted deprecated {version_name} ({res.protocol} {res.cipher})"
    if res.outcome != "refused":
        return "skip", f"unexpected probe outcome for {version_name}: {res.outcome} ({res.detail})"
    return "pass", f"handshake refused: {res.detail}"


def check_tls_01(ctx: AuditContext) -> tuple[str, str]:
    return _check_legacy(ctx, "TLSv1.0")


def check_tls_02(ctx: AuditContext) -> tuple[str, str]:
    return _check_legacy(ctx, "TLSv1.1")


def _check_modern(ctx: AuditContext, version_name: str) -> tuple[str, str]:
    _ensure_modern_controls(ctx)
    res = ctx.tls_state[version_name]
    assert isinstance(res, TlsProbeOutcome)
    if res.outcome == "ok":
        return "pass", f"negotiated {res.protocol} ({res.cipher})"
    if res.outcome == "client_unsupported":
        return "skip", f"client cannot probe {version_name}: {res.detail}"
    if res.outcome == "cert_error":
        return "fail", f"{version_name} reachable but certificate verification failed: {res.detail}"
    return "fail", f"{version_name} handshake failed: {res.detail}"


def check_tls_03(ctx: AuditContext) -> tuple[str, str]:
    return _check_modern(ctx, "TLSv1.2")


def check_tls_04(ctx: AuditContext) -> tuple[str, str]:
    return _check_modern(ctx, "TLSv1.3")


def check_tls_05(ctx: AuditContext) -> tuple[str, str]:
    cfg = ctx.config
    if not cfg.ca_path.exists():
        return "skip", f"CA certificate missing: {cfg.ca_path}"

    failures: list[str] = []
    verified: list[str] = []
    for hostname in REQUIRED_HOSTNAMES:
        res = _call_probe(ctx, "TLSv1.3", server_hostname=hostname, verify=True)
        if res.outcome == "client_unsupported":
            res = _call_probe(ctx, "TLSv1.2", server_hostname=hostname, verify=True)
        if res.outcome == "refused":
            # Fall back to TLS 1.2 if TLS 1.3 is disabled.
            res = _call_probe(ctx, "TLSv1.2", server_hostname=hostname, verify=True)
        if res.outcome == "ok":
            verified.append(hostname)
            if res.cert_der:
                ctx.tls_state["leaf_der"] = res.cert_der
            if res.cert_dict:
                ctx.tls_state["leaf_dict"] = res.cert_dict
        else:
            failures.append(f"{hostname}:{res.outcome}({res.detail})")

    if failures:
        return "fail", f"verification failed for {', '.join(failures)}"
    return "pass", f"verified against {cfg.ca_path} for {', '.join(verified)}"


def check_tls_06(ctx: AuditContext) -> tuple[str, str]:
    _ensure_modern_controls(ctx)
    leaf_der = ctx.tls_state.get("leaf_der")
    if not isinstance(leaf_der, (bytes, bytearray)):
        # Diagnostic only. Never use this result as proof of trust or protocol support.
        for version in ("TLSv1.3", "TLSv1.2"):
            if ctx.tls_state[version].outcome == "cert_error":
                leaf_der = _call_probe(ctx, version, server_hostname="localhost", verify=False).cert_der
                if leaf_der:
                    break
        if not leaf_der:
            return "skip", "no served leaf certificate DER captured"

    try:
        info = parse_leaf_cert_info(bytes(leaf_der))
    except ValueError as exc:
        return "fail", f"unable to parse served leaf certificate SPKI: {exc}"

    not_after = info["not_after"]
    assert isinstance(not_after, datetime)
    now = ctx.tls_state.get("now_utc")
    ref_now = now if isinstance(now, datetime) else datetime.now(timezone.utc)
    days_left = int((not_after - ref_now).total_seconds() // 86400)

    key_type = str(info["key_type"])
    key_bits = int(info["key_bits"])
    curve = str(info["curve"])
    meets_key = bool(info["meets_policy"])
    key_desc = f"{key_type} {curve}".strip() if key_type == "EC" else f"{key_type} {key_bits}-bit"

    issues: list[str] = []
    if days_left < 0:
        issues.append(f"expired ({days_left}d)")
    elif days_left < MIN_VALIDITY_DAYS:
        issues.append(f"expires in {days_left}d (< {MIN_VALIDITY_DAYS}d)")
    if not meets_key:
        issues.append(f"weak/unsupported leaf key ({key_desc})")

    if issues:
        return "fail", f"{'; '.join(issues)}; key={key_desc}, days_left={days_left}"
    return "pass", f"valid {days_left}d (notAfter {not_after.strftime('%Y-%m-%d')}), leaf key={key_desc}"


def register(registry: CheckRegistry) -> None:
    registry.check(
        "TLS-01",
        "TLS 1.0 handshake is refused",
        "TLS",
        "high",
        remediation="Set ssl_protocols TLSv1.2 TLSv1.3; in edge/nginx.conf.",
    )(check_tls_01)
    registry.check(
        "TLS-02",
        "TLS 1.1 handshake is refused",
        "TLS",
        "high",
        remediation="Set ssl_protocols TLSv1.2 TLSv1.3; in edge/nginx.conf.",
    )(check_tls_02)
    registry.check(
        "TLS-03",
        "TLS 1.2 handshake succeeds",
        "TLS",
        "critical",
        remediation="Enable TLSv1.2 with ECDHE AEAD ciphers and a valid certificate on the edge.",
    )(check_tls_03)
    registry.check(
        "TLS-04",
        "TLS 1.3 handshake succeeds",
        "TLS",
        "high",
        remediation="Enable TLSv1.3 in edge/nginx.conf.",
    )(check_tls_04)
    registry.check(
        "TLS-05",
        "Certificate verifies against local CA and hostnames",
        "TLS",
        "high",
        remediation="Generate the leaf cert with SANs for localhost and aegis.local signed by pki/out/ca.crt.",
    )(check_tls_05)
    registry.check(
        "TLS-06",
        "Certificate validity and key strength meet policy",
        "TLS",
        "medium",
        remediation="Rotate the leaf certificate to EC P-256+ or RSA >= 2048-bit with >= 14 days validity.",
    )(check_tls_06)
