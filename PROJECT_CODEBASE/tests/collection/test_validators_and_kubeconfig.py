"""Focused unit & negative-path tests for Phase B loopback, bounds, and private kubeconfig validators."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest

from experiments.collection.validators import (
    CollectionBounds,
    KubeconfigError,
    LoopbackUrlError,
    load_private_kubeconfig,
    validate_loopback_url,
)


@pytest.mark.req("FR-08, BR-24")
@pytest.mark.parametrize(
    "valid_url,expected",
    [
        ("http://127.0.0.1:18001/", "http://127.0.0.1:18001"),
        ("http://localhost:8010", "http://localhost:8010"),
        ("https://127.0.0.1:6443", "https://127.0.0.1:6443"),
        ("http://[::1]:9090/", "http://[::1]:9090"),
    ],
)
def test_validate_loopback_url_accepts_explicit_loopback(valid_url: str, expected: str) -> None:
    assert validate_loopback_url(valid_url, "test_url") == expected


@pytest.mark.req("FR-08, BR-24")
@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "ftp://127.0.0.1:9090",
        "http://example.com:9090",
        "http://10.0.0.5:8000",
        "https://192.168.1.25:6443",
        "http://user:pass@127.0.0.1:9090",
        "http://:9090",
    ],
)
def test_validate_loopback_url_rejects_non_loopback_and_malformed(bad_url: str) -> None:
    with pytest.raises(LoopbackUrlError):
        validate_loopback_url(bad_url, "test_url")


@pytest.mark.req("FR-08")
@pytest.mark.parametrize(
    "kwargs",
    [
        {"seat_requests": 0, "order_requests": 5},
        {"seat_requests": 5, "order_requests": 0},
        {"seat_requests": 1001, "order_requests": 5},
        {"concurrency": 0},
        {"concurrency": 32},
        {"timeout_s": 0.1},
        {"max_traces": 500},
    ],
)
def test_collection_bounds_rejects_out_of_bounds_inputs(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        CollectionBounds(**kwargs)


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


@pytest.mark.req("FR-08, BR-24")
def test_load_private_kubeconfig_inline_certs_and_cleanup(tmp_path: Path) -> None:
    kc_path = tmp_path / "private.kubeconfig"
    kc_path.write_text(
        f"""
apiVersion: v1
kind: Config
current-context: kind-test
clusters:
  - name: kind-test
    cluster:
      server: https://127.0.0.1:6443
      certificate-authority-data: {_b64("FAKE-CA-PEM")}
contexts:
  - name: kind-test
    context:
      cluster: kind-test
      user: kind-user
users:
  - name: kind-user
    user:
      client-certificate-data: {_b64("FAKE-CERT-PEM")}
      client-key-data: {_b64("FAKE-KEY-PEM")}
""",
        encoding="utf-8",
    )

    kc = load_private_kubeconfig(kc_path)
    assert kc.server_url == "https://127.0.0.1:6443"
    assert kc.context_name == "kind-test"

    with kc.httpx_tls_kwargs() as (tls_kwargs, headers):
        ca_file = Path(tls_kwargs["verify"])
        cert_file = Path(tls_kwargs["cert"][0])
        key_file = Path(tls_kwargs["cert"][1])
        assert ca_file.read_text(encoding="utf-8") == "FAKE-CA-PEM"
        assert cert_file.read_text(encoding="utf-8") == "FAKE-CERT-PEM"
        assert key_file.read_text(encoding="utf-8") == "FAKE-KEY-PEM"
        assert headers == {}

    assert not ca_file.exists()
    assert not cert_file.exists()
    assert not key_file.exists()


@pytest.mark.req("FR-08, BR-24")
def test_load_private_kubeconfig_token_file(tmp_path: Path) -> None:
    tok_file = tmp_path / "token.txt"
    tok_file.write_text("private-ro-token\n", encoding="utf-8")
    kc_path = tmp_path / "token.kubeconfig"
    kc_path.write_text(
        """
apiVersion: v1
kind: Config
current-context: ro-ctx
clusters:
  - name: local
    cluster:
      server: https://localhost:6443
      insecure-skip-tls-verify: true
contexts:
  - name: ro-ctx
    context:
      cluster: local
      user: ro-user
users:
  - name: ro-user
    user:
      tokenFile: token.txt
""",
        encoding="utf-8",
    )
    kc = load_private_kubeconfig(kc_path)
    with kc.httpx_tls_kwargs() as (tls_kwargs, headers):
        assert tls_kwargs["verify"] is False
        assert headers["Authorization"] == "Bearer private-ro-token"


@pytest.mark.req("FR-08, BR-24")
def test_load_private_kubeconfig_negative_paths(tmp_path: Path) -> None:
    with pytest.raises(KubeconfigError):
        load_private_kubeconfig(tmp_path / "missing.kubeconfig")

    bad_yaml = tmp_path / "bad.kubeconfig"
    bad_yaml.write_text("- not-a-mapping\n", encoding="utf-8")
    with pytest.raises(KubeconfigError):
        load_private_kubeconfig(bad_yaml)

    non_loopback = tmp_path / "remote.kubeconfig"
    non_loopback.write_text(
        """
current-context: remote
clusters:
  - name: remote
    cluster:
      server: https://10.20.30.40:6443
contexts:
  - name: remote
    context:
      cluster: remote
      user: u
users:
  - name: u
    user:
      token: abc
""",
        encoding="utf-8",
    )
    with pytest.raises(KubeconfigError, match="loopback"):
        load_private_kubeconfig(non_loopback)

    missing_auth = tmp_path / "noauth.kubeconfig"
    missing_auth.write_text(
        """
current-context: local
clusters:
  - name: local
    cluster:
      server: https://127.0.0.1:6443
contexts:
  - name: local
    context:
      cluster: local
      user: u
users:
  - name: u
    user: {}
""",
        encoding="utf-8",
    )
    with pytest.raises(KubeconfigError, match="token"):
        load_private_kubeconfig(missing_auth)


@pytest.mark.req("FR-08, BR-24")
def test_httpx_ssl_context_loads_verified_client_cert_chain(tmp_path: Path) -> None:
    import ssl
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-k8s-ca")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    cli_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cli_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kubernetes-admin")])
    cli_cert = (
        x509.CertificateBuilder()
        .subject_name(cli_name)
        .issuer_name(ca_name)
        .public_key(cli_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(ca_key, hashes.SHA256())
    )
    ca_b64 = base64.b64encode(ca_cert.public_bytes(serialization.Encoding.PEM)).decode("ascii")
    cert_b64 = base64.b64encode(cli_cert.public_bytes(serialization.Encoding.PEM)).decode("ascii")
    key_b64 = base64.b64encode(
        cli_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
    ).decode("ascii")

    kc_path = tmp_path / "mtls.kubeconfig"
    kc_path.write_text(
        f"""
apiVersion: v1
kind: Config
current-context: kind-test
clusters:
  - name: kind-test
    cluster:
      server: https://127.0.0.1:6443
      certificate-authority-data: {ca_b64}
contexts:
  - name: kind-test
    context:
      cluster: kind-test
      user: kind-user
users:
  - name: kind-user
    user:
      client-certificate-data: {cert_b64}
      client-key-data: {key_b64}
""",
        encoding="utf-8",
    )
    kc = load_private_kubeconfig(kc_path)
    with kc.httpx_ssl_context_kwargs() as (ssl_kwargs, headers):
        assert isinstance(ssl_kwargs["verify"], ssl.SSLContext)
        assert "cert" not in ssl_kwargs
        assert headers == {}
