from __future__ import annotations

from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from pathlen import (
    basic_constraints,
    chain_batch,
    check_path_length,
    check_terminal,
    parse_chain,
    validate_chain,
)


def _key():
    return ec.generate_private_key(ec.SECP256R1())


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _certificate(
    subject_cn: str,
    issuer_cn: str,
    key,
    issuer_key,
    *,
    ca: bool,
    path_length: int | None = None,
    basic_constraints_extension: bool = True,
) -> x509.Certificate:
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject_cn))
        .issuer_name(_name(issuer_cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
    )
    if basic_constraints_extension:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=ca, path_length=path_length),
            critical=True,
        )
    return builder.sign(issuer_key, hashes.SHA256())


def _make_chain(
    root_path_length: int,
    intermediate_path_lengths: tuple[int | None, ...],
    *,
    leaf_ca: bool = False,
):
    root_key = _key()
    root = _certificate(
        "Public Root",
        "Public Root",
        root_key,
        root_key,
        ca=True,
        path_length=root_path_length,
    )

    issuer_key = root_key
    issuer_cn = "Public Root"
    reversed_intermediates: list[x509.Certificate] = []
    for index in range(len(intermediate_path_lengths) - 1, -1, -1):
        intermediate_key = _key()
        common_name = f"Public Intermediate {index}"
        certificate = _certificate(
            common_name,
            issuer_cn,
            intermediate_key,
            issuer_key,
            ca=True,
            path_length=intermediate_path_lengths[index],
        )
        reversed_intermediates.append(certificate)
        issuer_key = intermediate_key
        issuer_cn = common_name

    leaf_key = _key()
    leaf = _certificate(
        "Public Leaf",
        issuer_cn,
        leaf_key,
        issuer_key,
        ca=leaf_ca,
        basic_constraints_extension=leaf_ca,
    )
    return [leaf, *reversed(reversed_intermediates), root]


def _pem(chain) -> bytes:
    return b"".join(certificate.public_bytes(Encoding.PEM) for certificate in chain)


def test_public_parse_chain_detects_missing_root():
    root_path_length = 2
    chain = _make_chain(root_path_length, (1,))
    parsed = parse_chain(_pem(chain[:2]))
    common_names = [
        certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        for certificate in parsed
    ]
    assert common_names == ["Public Leaf", "Public Intermediate 0"]
    assert validate_chain(parsed) == ["incomplete_chain"]


def test_public_basic_constraints_are_structured():
    chain = _make_chain(3, (1, 2))
    constraints = basic_constraints(chain[1])
    assert constraints == {"ca": True, "path_length": 1}


def test_public_path_length_rejects_limit_breach():
    chain = _make_chain(9, (0, 0))
    assert check_path_length(chain, [None, 0, 0, 9]) is False


def test_public_terminal_ca_is_rejected():
    chain = _make_chain(2, (1,), leaf_ca=True)
    assert check_terminal(chain) is False


def test_public_batch_keeps_chains_independent():
    first = _make_chain(1, (0,))
    second = _make_chain(2, (0, 1))
    result = chain_batch([first, second])
    assert result["total"] == 2
    assert [entry["valid"] for entry in result["results"]] == [True, True]