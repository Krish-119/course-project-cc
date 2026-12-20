"""Bootstrap self-signed CA & TLS Secret (`webhook-tls`) + patch `caBundle` for KIND (AUD-03)."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
import subprocess
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def generate_webhook_certs(
    service_name: str = "remediation-admission-webhook",
    namespace: str = "aiops-platform",
) -> tuple[bytes, bytes, bytes]:
    """Return (ca_cert_pem, server_cert_pem, server_key_pem) with valid Kubernetes SANs."""
    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "aiops-webhook-ca")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName(service_name),
            x509.DNSName(f"{service_name}.{namespace}"),
            x509.DNSName(f"{service_name}.{namespace}.svc"),
            x509.DNSName(f"{service_name}.{namespace}.svc.cluster.local"),
        ]
    )
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{service_name}.{namespace}.svc")]))
        .issuer_name(ca_subject)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(san, critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    srv_pem = srv_cert.public_bytes(serialization.Encoding.PEM)
    key_pem = srv_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return ca_pem, srv_pem, key_pem


def apply_webhook_tls(context: str | None = None, namespace: str = "aiops-platform") -> str:
    """Create/replace `webhook-tls` Secret and patch `aiops-remediation-webhook-guard` caBundle."""
    ca_pem, srv_pem, key_pem = generate_webhook_certs(namespace=namespace)
    ca_b64 = base64.b64encode(ca_pem).decode("ascii")
    kcmd = ["kubectl"] + (["--context", context] if context else [])

    with tempfile.TemporaryDirectory() as tmp:
        crt_p = Path(tmp) / "tls.crt"
        key_p = Path(tmp) / "tls.key"
        crt_p.write_bytes(srv_pem)
        key_p.write_bytes(key_pem)
        sec_yaml = subprocess.run(
            kcmd + ["create", "secret", "tls", "webhook-tls", "-n", namespace, f"--cert={crt_p}", f"--key={key_p}", "--dry-run=client", "-o", "yaml"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        subprocess.run(kcmd + ["apply", "-f", "-"], input=sec_yaml, check=True, text=True, capture_output=True)

    patch = json.dumps([{"op": "add", "path": "/webhooks/0/clientConfig/caBundle", "value": ca_b64}])
    subprocess.run(
        kcmd + ["patch", "validatingwebhookconfiguration", "aiops-remediation-webhook-guard", "--type=json", "-p", patch],
        check=True,
        capture_output=True,
        text=True,
    )
    return ca_b64


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--context", default=None)
    args = ap.parse_args()
    b64 = apply_webhook_tls(context=args.context)
    print(f"WEBHOOK_TLS_BOOTSTRAPPED caBundle_len={len(b64)}")
