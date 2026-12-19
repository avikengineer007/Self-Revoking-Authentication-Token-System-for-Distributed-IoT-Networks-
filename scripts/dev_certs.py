"""Generate development CA and service mTLS certificates into certs/."""

from __future__ import annotations

import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def _write_key_and_cert(
    out_dir: Path,
    name: str,
    cn: str,
    ca_key: rsa.RSAPrivateKey | None = None,
    ca_cert: x509.Certificate | None = None,
    is_ca: bool = False,
) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = ca_cert.subject if ca_cert else subject
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    cert = builder.sign(private_key=ca_key or key, algorithm=hashes.SHA256())
    (out_dir / f"{name}.key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    (out_dir / f"{name}.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return key, cert


def main() -> None:
    out_dir = Path("certs")
    out_dir.mkdir(exist_ok=True)
    ca_key, ca_cert = _write_key_and_cert(out_dir, "ca", "iot-dev-ca", is_ca=True)
    _write_key_and_cert(out_dir, "service", "iot-internal-service", ca_key=ca_key, ca_cert=ca_cert)
    print(f"Generated dev mTLS CA and service certs in {out_dir.resolve()}")


if __name__ == "__main__":
    main()
