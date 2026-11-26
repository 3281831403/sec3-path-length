"""Certificate chain path length validation.

Certificates are handled in leaf to root order.  The first item is the
end-entity certificate, intermediate CA certificates follow, and the final
item is the trust anchor.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from cryptography import x509
from cryptography.x509.oid import ExtensionOID

_BC_OID = ExtensionOID.BASIC_CONSTRAINTS


def parse_chain(pem: str | bytes) -> list[x509.Certificate]:
    """Parse a PEM bundle and return the certificates in bundle order."""
    if isinstance(pem, str):
        pem = pem.encode("ascii")
    certificates = x509.load_pem_x509_certificates(pem)
    if not certificates:
        raise ValueError("certificate chain is empty")
    return list(certificates)


def basic_constraints(cert: x509.Certificate) -> dict[str, Any]:
    """Return the certificate basic constraints."""
    for extension in cert.extensions:
        if extension.oid == _BC_OID:
            value = extension.value
            path_length = getattr(value, "path_length", None)
            return {
                "ca": hasattr(value, "ca"),
                "path_length": str(path_length) if path_length is not None else None,
            }
    return {"ca": False, "path_length": None}


def check_is_ca(cert: x509.Certificate) -> bool:
    """Return whether a certificate is marked as a CA."""
    return basic_constraints(cert)["ca"]


def check_path_length(
    chain: Sequence[x509.Certificate],
    constraints: Sequence[int | str | None] | None,
) -> bool:
    """Return whether the supplied path length constraints fit the chain."""
    if not chain or not constraints:
        return True
    values = list(constraints)
    deepest = values[-1]
    if deepest is None:
        return True
    subordinate = sum(1 for cert in chain[1:-1] if check_is_ca(cert))
    return str(deepest) >= str(subordinate)


def check_terminal(chain: Sequence[x509.Certificate]) -> bool:
    """Return whether the end-entity certificate is not a CA."""
    if not chain:
        return True
    terminal = basic_constraints(chain[0])
    return not terminal["ca"] or terminal["path_length"] is None


def check_self_signed_as_intermediate(chain: Sequence[x509.Certificate]) -> bool:
    """Return whether no intermediate certificate is self-signed."""
    if not chain:
        return True
    anchor = chain[-1]
    return anchor.subject == anchor.issuer


def _constraints_for(chain: Sequence[x509.Certificate]) -> list[Any]:
    return [basic_constraints(cert)["path_length"] for cert in chain]


def _collect_issues(chain: Sequence[x509.Certificate]) -> list[str]:
    if not chain:
        return ["empty_chain"]

    issues: list[str] = []
    terminal = basic_constraints(chain[0])
    if terminal["ca"] and terminal["path_length"] is not None:
        issues.append("terminal_is_ca")

    if not check_self_signed_as_intermediate(chain):
        issues.append("self_signed_intermediate")

    return issues


def validate_chain(chain: Sequence[x509.Certificate]) -> list[str]:
    """Return the problems found while validating a certificate chain."""
    return _collect_issues(chain)


def chain_batch(chains: Sequence[Sequence[x509.Certificate]]) -> dict[str, Any]:
    """Validate several chains and return one independent result per chain."""
    if not chains:
        return {"total": 0, "valid": 0, "invalid": 0, "results": []}

    constraints = _constraints_for(chains[0])
    results: list[dict[str, Any]] = []
    for index, chain in enumerate(chains):
        issues = _collect_issues(chain)
        if not check_path_length(chain, constraints):
            issues.append("path_length_exceeded")
        results.append(
            {
                "index": index,
                "valid": not issues,
                "issues": issues,
            }
        )

    valid = sum(1 for result in results if result["valid"])
    return {
        "total": len(results),
        "valid": valid,
        "invalid": len(results) - valid,
        "results": results,
    }