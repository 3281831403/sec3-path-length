"""Certificate chain path length validation.

Certificates are handled in leaf to root order.  The first item is the
end-entity certificate, intermediate CA certificates follow, and the final
item is the trust anchor.

Validation rules implemented here:

* :func:`basic_constraints` reports the parsed ``CA`` / ``path_length`` values
  without coercing an absent ``pathLengthConstraint``.
* A missing ``pathLengthConstraint`` value is treated as zero by
  :func:`check_path_length` (the most restrictive budget).
* Every CA certificate is checked against the number of subordinate CA
  certificates below it, so the allowed path length decreases at every level
  rather than only checking the root.
* The terminal (leaf) certificate must not be a CA.
* A self-signed certificate is only acceptable as the final trust anchor; a
  self-signed certificate in an intermediate position is rejected.
* An intermediate issuer without a Basic Constraints extension is reported as
  ``missing_constraints``.
* A chain that does not end at a self-signed root is ``incomplete_chain``.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from cryptography import x509
from cryptography.x509.oid import ExtensionOID

_BC_OID = ExtensionOID.BASIC_CONSTRAINTS

# Issue codes are part of the behavioural contract; keep them stable.
EMPTY_CHAIN = "empty_chain"
INCOMPLETE_CHAIN = "incomplete_chain"
TERMINAL_IS_CA = "terminal_is_ca"
SELF_SIGNED_INTERMEDIATE = "self_signed_intermediate"
MISSING_CONSTRAINTS = "missing_constraints"
PATH_LENGTH_EXCEEDED = "path_length_exceeded"


def parse_chain(pem: str | bytes) -> list[x509.Certificate]:
    """Parse a PEM bundle and return the certificates in bundle order."""
    if isinstance(pem, str):
        pem = pem.encode("ascii")
    certificates = x509.load_pem_x509_certificates(pem)
    if not certificates:
        raise ValueError("certificate chain is empty")
    return list(certificates)


def _basic_constraints_extension(
    cert: x509.Certificate,
) -> x509.Extension[x509.BasicConstraints] | None:
    """Return the Basic Constraints extension, or ``None`` when absent."""
    for extension in cert.extensions:
        if extension.oid == _BC_OID:
            return extension  # type: ignore[return-value]
    return None


def has_basic_constraints(cert: x509.Certificate) -> bool:
    """Return whether the certificate carries a Basic Constraints extension."""
    return _basic_constraints_extension(cert) is not None


def basic_constraints(cert: x509.Certificate) -> dict[str, Any]:
    """Return the certificate basic constraints.

    A present extension yields the literal ``ca`` boolean and the integer
    ``path_length`` (``None`` when no ``pathLengthConstraint`` was encoded).
    A missing extension is reported as a non-CA without a path length.
    """
    extension = _basic_constraints_extension(cert)
    if extension is None:
        return {"ca": False, "path_length": None}
    value = extension.value
    return {
        "ca": bool(value.ca),
        "path_length": value.path_length,
    }


def check_is_ca(cert: x509.Certificate) -> bool:
    """Return whether a certificate is marked as a CA."""
    return basic_constraints(cert)["ca"]


def _effective_limit(value: int | str | None) -> int:
    """Normalise a path length constraint.

    A missing constraint (``None``) is handled as zero per the task contract.
    Numeric strings are accepted for tolerance of serialised constraints.
    """
    if value is None:
        return 0
    if isinstance(value, bool):
        return int(value)
    return int(value)


def check_path_length(
    chain: Sequence[x509.Certificate],
    constraints: Sequence[int | str | None] | None,
) -> bool:
    """Return whether the supplied path length constraints fit the chain.

    ``constraints`` is aligned with ``chain`` in leaf to root order.  For each
    CA position the effective limit (a missing value counts as zero) must be
    at least the number of subordinate CA certificates below that position.
    Checking every position is what makes the budget decrease level by level;
    a zero-length intermediate may sign an end entity but no further CA.
    """
    if not chain:
        return True

    if constraints is None:
        values: Sequence[int | str | None] = _constraints_for(chain)
    else:
        values = list(constraints)
    if not values:
        return True

    length = len(chain)
    for index in range(1, length):
        raw_limit = values[index] if index < len(values) else None
        try:
            limit = _effective_limit(raw_limit)
        except (TypeError, ValueError):
            # An unparsable constraint cannot be trusted to permit a path.
            return False

        # Subordinate CA certificates below ``index`` live at intermediate
        # positions 1 .. index-1.  The leaf (position 0) is an end entity and
        # is handled separately by check_terminal().
        subordinate_cas = sum(
            1 for below in range(1, index) if check_is_ca(chain[below])
        )
        if subordinate_cas > limit:
            return False

    return True


def check_terminal(chain: Sequence[x509.Certificate]) -> bool:
    """Return whether the end-entity certificate is not a CA.

    ``True`` means the terminal certificate is a proper end entity; ``False``
    means it is itself marked as a CA and could issue further certificates.
    """
    if not chain:
        return True
    terminal = basic_constraints(chain[0])
    return not terminal["ca"]


def is_self_signed(cert: x509.Certificate) -> bool:
    """Return whether the certificate is self-issued (subject == issuer)."""
    return cert.subject == cert.issuer


def check_self_signed_as_intermediate(chain: Sequence[x509.Certificate]) -> bool:
    """Return whether no intermediate certificate is self-signed.

    ``True`` means the check passes (no self-signed intermediate); ``False``
    means a self-signed certificate occupies an intermediate position.  The
    final element is treated as the trust anchor and is allowed to be
    self-signed.
    """
    if not chain:
        return True
    return not any(is_self_signed(cert) for cert in chain[1:-1])


def _chain_reaches_root(chain: Sequence[x509.Certificate]) -> bool:
    """Return whether the chain terminates at a self-signed root."""
    if not chain:
        return False
    anchor = chain[-1]
    return is_self_signed(anchor)


def _has_missing_constraints_extension(chain: Sequence[x509.Certificate]) -> bool:
    """Return whether an intermediate issuer lacks Basic Constraints."""
    return any(not has_basic_constraints(cert) for cert in chain[1:-1])


def _constraints_for(chain: Sequence[x509.Certificate]) -> list[Any]:
    return [basic_constraints(cert)["path_length"] for cert in chain]


def _collect_issues(chain: Sequence[x509.Certificate]) -> list[str]:
    if not chain:
        return [EMPTY_CHAIN]

    # Without a self-signed trust anchor the path cannot be evaluated as a
    # complete chain; report only the incompleteness.  This keeps the result
    # stable (and exactly ``["incomplete_chain"]``) for a truncated bundle.
    if not _chain_reaches_root(chain):
        return [INCOMPLETE_CHAIN]

    issues: list[str] = []

    if not check_terminal(chain):
        issues.append(TERMINAL_IS_CA)

    if not check_self_signed_as_intermediate(chain):
        issues.append(SELF_SIGNED_INTERMEDIATE)

    if _has_missing_constraints_extension(chain):
        issues.append(MISSING_CONSTRAINTS)

    if not check_path_length(chain, _constraints_for(chain)):
        issues.append(PATH_LENGTH_EXCEEDED)

    return issues


def validate_chain(chain: Sequence[x509.Certificate]) -> list[str]:
    """Return the problems found while validating a certificate chain."""
    return _collect_issues(chain)


def chain_batch(chains: Sequence[Sequence[x509.Certificate]]) -> dict[str, Any]:
    """Validate several chains and return one independent result per chain.

    Every chain is validated against its own constraints; state from one chain
    (including the constraints derived from it) never leaks into another.
    """
    if not chains:
        return {"total": 0, "valid": 0, "invalid": 0, "results": []}

    results: list[dict[str, Any]] = []
    for index, chain in enumerate(chains):
        issues = _collect_issues(chain)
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
