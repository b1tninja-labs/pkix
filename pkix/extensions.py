"""Decoders for the extensions path validation reads (RFC 5280 section 4.2.1).

`asn1core` hands over an extension's payload as bytes and leaves the meaning to this package, so the
shapes that section 6.1 consumes are read here: basic constraints, key usage, certificate policies,
policy mappings, policy constraints and inhibit anyPolicy. Name constraints and alternative names
live in `pkix.names`.

Every decoder takes the `asn1core.Extension` (or None) and refuses a value that is not DER of the
documented type with `MalformedExtension`. None in, None out: absence is information and is never
confused with an empty value.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

import asn1core
import asn1core.extensions

from ._algorithms import key_algorithm_of
from .errors import KeyUsageInconsistent, MalformedExtension

__all__ = [
    "ANY_POLICY",
    "BasicConstraints",
    "PolicyConstraints",
    "PolicyInformation",
    "check_certificate_key_usage",
    "check_key_usage_consistency",
    "check_request_extensions",
    "duplicate_extension",
    "key_usage",
    "parse_basic_constraints",
    "parse_certificate_policies",
    "parse_inhibit_any_policy",
    "parse_key_usage",
    "parse_policy_constraints",
    "parse_policy_mappings",
    "require_unique_extensions",
]

BASIC_CONSTRAINTS = "2.5.29.19"
KEY_USAGE = "2.5.29.15"
CERTIFICATE_POLICIES = "2.5.29.32"
POLICY_MAPPINGS = "2.5.29.33"
POLICY_CONSTRAINTS = "2.5.29.36"
INHIBIT_ANY_POLICY = "2.5.29.54"
ANY_POLICY = "2.5.29.32.0"

# RFC 5280 section 4.2.1.3, KeyUsage ::= BIT STRING { digitalSignature (0) ... decipherOnly (8) }.
_KEY_USAGE_BITS = (
    "digitalSignature",
    "nonRepudiation",
    "keyEncipherment",
    "dataEncipherment",
    "keyAgreement",
    "keyCertSign",
    "cRLSign",
    "encipherOnly",
    "decipherOnly",
)


def duplicate_extension(extensions: Iterable[asn1core.Extension]) -> str | None:
    """The dotted OID of the first extension that occurs more than once, or None.

    RFC 5280 section 4.2: "A certificate MUST NOT include more than one instance of a particular
    extension." `Certificate.extension()` answers with the first instance and a dictionary keyed by
    OID keeps the last, so a document with two is read two ways by two consumers.
    """
    seen: set[tuple[int, ...]] = set()
    for ext in extensions:
        if ext.oid in seen:
            return ext.dotted_oid
        seen.add(ext.oid)
    return None


def require_unique_extensions(extensions: Iterable[asn1core.Extension], what: str) -> None:
    """Raise `MalformedExtension` naming the OID when `extensions` repeats one.

    `what` says which structure carried them ("a certificate", "a CRL", "a CRL entry", ...). The
    certificate rule is RFC 5280 section 4.2. Sections 5.2 and 5.3 carry no such sentence for CRLs and
    their entries, which share the `Extensions` type of Appendix A.1; pkix applies the same rule
    there, because a CRL that two readers can read two ways is not evidence for either.
    """
    duplicated = duplicate_extension(extensions)
    if duplicated is not None:
        raise MalformedExtension(f"{what} has more than one instance of extension {duplicated}")


def check_request_extensions(request: asn1core.CertificationRequest) -> None:
    """Refuse a certification request whose extensionRequest repeats an extension.

    The extensions a PKCS #10 request asks for become the extensions of the certificate, which
    RFC 5280 section 4.2 allows one instance of each. Raises `MalformedExtension`, also for an
    extensionRequest that `asn1core` refuses (it is single-valued, RFC 2985 section 5.4.2).
    """
    try:
        requested = asn1core.requested_extensions(request)
    except asn1core.Asn1Error as exc:
        raise MalformedExtension(f"extensionRequest: {exc}") from exc
    require_unique_extensions(requested, "a certification request")


def _decode(ext: asn1core.Extension, what: str) -> asn1core.Node:
    try:
        node, end = asn1core.decode(ext.value, der=True)
    except asn1core.Asn1Error as exc:
        raise MalformedExtension(f"{what} is not DER: {exc}") from exc
    if end != len(ext.value):
        raise MalformedExtension(f"{what} has trailing octets after its value")
    return node


def _universal(node: asn1core.Node, number: int) -> bool:
    return node.tag.is_universal() and node.tag.number == number


def _context(node: asn1core.Node, number: int) -> bool:
    return node.tag.tag_class is asn1core.TagClass.context and node.tag.number == number


def _integer(node: asn1core.Node, what: str) -> int:
    if not node.payload:
        raise MalformedExtension(f"{what} is not an INTEGER")
    value = int.from_bytes(node.payload, "big", signed=True)
    if value < 0:
        raise MalformedExtension(f"{what} is negative; the type is INTEGER (0..MAX)")
    return value


def _oid(node: asn1core.Node, what: str) -> str:
    if not _universal(node, 6) or node.payload is None:
        raise MalformedExtension(f"{what} is not an OBJECT IDENTIFIER")
    try:
        return ".".join(str(arc) for arc in asn1core.decode_oid(node.payload))
    except asn1core.Asn1Error as exc:
        raise MalformedExtension(f"{what} is not a valid OBJECT IDENTIFIER: {exc}") from exc


@dataclass(frozen=True, slots=True)
class BasicConstraints:
    """RFC 5280 section 4.2.1.9: `cA BOOLEAN DEFAULT FALSE`, `pathLenConstraint INTEGER OPTIONAL`."""

    ca: bool
    path_length: int | None


def parse_basic_constraints(ext: asn1core.Extension | None) -> BasicConstraints | None:
    if ext is None:
        return None
    node = _decode(ext, "basicConstraints")
    if not _universal(node, 16) or not node.constructed:
        raise MalformedExtension("basicConstraints is not a SEQUENCE")
    ca = False
    path_length: int | None = None
    rest = list(node.children)
    if rest and _universal(rest[0], 1):
        if rest[0].payload != b"\xff":
            raise MalformedExtension("basicConstraints cA is not DER TRUE (FALSE is the DEFAULT)")
        ca = True
        rest.pop(0)
    if rest and _universal(rest[0], 2):
        path_length = _integer(rest[0], "pathLenConstraint")
        rest.pop(0)
    if rest:
        raise MalformedExtension("basicConstraints has unexpected fields")
    return BasicConstraints(ca=ca, path_length=path_length)


def parse_key_usage(ext: asn1core.Extension | None) -> frozenset[str] | None:
    """The set bits of KeyUsage by name (RFC 5280 section 4.2.1.3), or None when absent.

    A bit beyond the ninth is refused rather than ignored: RFC 5280 names nine and a tenth would be
    a document this code has not read.
    """
    if ext is None:
        return None
    # The DER reading is asn1core's (`asn1core.extensions.parse_key_usage`; PORTFOLIO.md section 9
    # item 15 makes asn1core the one reader of the standard extensions). It refuses a value that is
    # not a BIT STRING, a trailing 0 bit (X.690 11.2.2) and a value with no bit set (RFC 5280
    # section 4.2.1.3). What the bits mean to path validation, and the refusal of a bit RFC 5280
    # does not name, stay here.
    try:
        usage = asn1core.extensions.parse_key_usage(ext.value)
    except asn1core.Asn1Error as exc:
        raise MalformedExtension(f"keyUsage: {exc}") from exc
    unnamed = sorted(bit for bit in usage.bits if bit >= len(_KEY_USAGE_BITS))
    if unnamed:
        raise MalformedExtension(f"keyUsage sets bit {unnamed[0]}, which RFC 5280 does not name")
    return frozenset(usage.names)


def key_usage(certificate: asn1core.Certificate) -> frozenset[str] | None:
    """The certificate's keyUsage bits, or None when the extension is absent."""
    return parse_key_usage(certificate.extension(KEY_USAGE))


# SubjectPublicKeyInfo algorithms whose documents restrict keyUsage. id-ecPublicKey is RFC 5480
# section 2.1.1, id-ecDH and id-ecMQV section 2.1.2; the four CFRG curves are RFC 8410 section 3.
_ID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
_ID_EC_DH = "1.3.132.1.12"
_ID_EC_MQV = "1.3.132.1.13"
_ID_X25519 = "1.3.101.110"
_ID_X448 = "1.3.101.111"
_ID_ED25519 = "1.3.101.112"
_ID_ED448 = "1.3.101.113"

_ENCIPHERMENT = frozenset({"keyEncipherment", "dataEncipherment"})
_ONLY = frozenset({"encipherOnly", "decipherOnly"})
# RFC 5480 section 3 (keyTransport read as keyEncipherment, verified erratum 6670) with RFC 8813
# section 3 for id-ecDH and id-ecMQV; RFC 9295 section 3 for id-X25519 and id-X448. Same list.
_AGREEMENT_ONLY_FORBIDDEN = frozenset(
    {"digitalSignature", "nonRepudiation", "keyCertSign", "cRLSign"} | _ENCIPHERMENT
)
# RFC 9295 section 3: never present for id-Ed25519 or id-Ed448, whatever the certificate's role.
_EDDSA_FORBIDDEN = frozenset({"keyAgreement"} | _ENCIPHERMENT | _ONLY)


def _refuse(present: frozenset[str], forbidden: frozenset[str], what: str, cite: str) -> None:
    bad = sorted(present & forbidden)
    if bad:
        raise KeyUsageInconsistent(f"keyUsage asserts {', '.join(bad)} for {what} ({cite})")


def _agreement_only(usage: frozenset[str], what: str, cite: str) -> None:
    if "keyAgreement" not in usage:
        raise KeyUsageInconsistent(f"keyUsage lacks keyAgreement for {what} ({cite})")
    _refuse(usage, _AGREEMENT_ONLY_FORBIDDEN, what, cite)
    if usage >= _ONLY:
        # Both documents: "one of the following MAY" be present, encipherOnly or decipherOnly.
        raise KeyUsageInconsistent(
            f"keyUsage asserts both encipherOnly and decipherOnly for {what} ({cite})"
        )


def check_key_usage_consistency(
    algorithm: str | None, usage: frozenset[str] | None, *, ca: bool
) -> None:
    """Refuse a keyUsage that the document defining the subject key's algorithm forbids.

    `algorithm` is the dotted SubjectPublicKeyInfo algorithm OID, `usage` the bits from
    `parse_key_usage`, and `ca` whether basicConstraints asserts cA. Every rule is conditional on
    the extension being present, so `usage=None` passes, as does an algorithm no rule names. Raises
    `KeyUsageInconsistent`.

    - id-ecPublicKey: keyEncipherment and dataEncipherment MUST NOT be present (RFC 8813 section 3,
      which updates RFC 5480 section 3). The other bits of RFC 5480 section 3 are listed as MAY
      and are not refused here.
    - id-ecDH, id-ecMQV: keyAgreement MUST be present; digitalSignature, nonRepudiation,
      keyEncipherment, dataEncipherment, keyCertSign and cRLSign MUST NOT be (RFC 5480 section 3 as
      corrected by verified erratum 6670, with RFC 8813 section 3); one of encipherOnly or
      decipherOnly MAY be, so both together are refused.
    - id-X25519, id-X448: the same bits, from RFC 9295 section 3 (the new RFC 8410 section 5).
    - id-Ed25519, id-Ed448 (RFC 9295 section 3): keyEncipherment, dataEncipherment, keyAgreement,
      encipherOnly and decipherOnly MUST NOT be present in any role. A CA certificate MUST contain
      keyCertSign. A CRL issuer certificate (cRLSign asserted) MUST contain cRLSign, which it does.
      An end-entity certificate that is not a CRL issuer MUST contain one of nonRepudiation,
      digitalSignature or cRLSign, and MUST NOT contain keyCertSign.

    RSA (RFC 3279 section 2.3.1, RFC 4055) is not covered.
    """
    if usage is None:
        return
    if algorithm == _ID_EC_PUBLIC_KEY:
        _refuse(usage, _ENCIPHERMENT, "id-ecPublicKey", "RFC 8813 sec. 3")
    elif algorithm in (_ID_EC_DH, _ID_EC_MQV):
        what = "id-ecDH" if algorithm == _ID_EC_DH else "id-ecMQV"
        _agreement_only(usage, what, "RFC 5480 sec. 3, erratum 6670; RFC 8813 sec. 3")
    elif algorithm in (_ID_X25519, _ID_X448):
        what = "id-X25519" if algorithm == _ID_X25519 else "id-X448"
        _agreement_only(usage, what, "RFC 9295 sec. 3")
    elif algorithm in (_ID_ED25519, _ID_ED448):
        what = "id-Ed25519" if algorithm == _ID_ED25519 else "id-Ed448"
        cite = "RFC 9295 sec. 3"
        _refuse(usage, _EDDSA_FORBIDDEN, what, cite)
        if ca:
            if "keyCertSign" not in usage:
                raise KeyUsageInconsistent(
                    f"keyUsage lacks keyCertSign for a CA certificate with {what} ({cite})"
                )
        elif "cRLSign" not in usage:
            if not usage & {"nonRepudiation", "digitalSignature"}:
                raise KeyUsageInconsistent(
                    f"keyUsage has none of nonRepudiation, digitalSignature, cRLSign for an"
                    f" end-entity certificate with {what} ({cite})"
                )
            _refuse(usage, frozenset({"keyCertSign"}), f"an end-entity {what} key", cite)


def check_certificate_key_usage(certificate: asn1core.Certificate) -> None:
    """`check_key_usage_consistency` over a certificate's own SPKI, keyUsage and basicConstraints.

    RFC 5480 section 3 with RFC 8813 section 3, RFC 9295 section 3. Raises `KeyUsageInconsistent`,
    or `MalformedExtension` when keyUsage or basicConstraints does not decode.
    """
    basic = parse_basic_constraints(certificate.extension(BASIC_CONSTRAINTS))
    check_key_usage_consistency(
        key_algorithm_of(certificate.subject_public_key_info),
        key_usage(certificate),
        ca=basic is not None and basic.ca,
    )


@dataclass(frozen=True, slots=True)
class PolicyInformation:
    """One PolicyInformation: the OID in dotted form and each qualifier's whole DER encoding."""

    policy: str
    qualifiers: tuple[bytes, ...]


def parse_certificate_policies(
    ext: asn1core.Extension | None,
) -> tuple[PolicyInformation, ...] | None:
    """RFC 5280 section 4.2.1.4. A policy listed twice is refused: the section forbids it."""
    if ext is None:
        return None
    node = _decode(ext, "certificatePolicies")
    if not _universal(node, 16) or not node.constructed or not node.children:
        raise MalformedExtension("certificatePolicies is not a non-empty SEQUENCE")
    out: list[PolicyInformation] = []
    seen: set[str] = set()
    for item in node.children:
        if not _universal(item, 16) or not item.constructed or not 1 <= len(item.children) <= 2:
            raise MalformedExtension("a PolicyInformation is a SEQUENCE of one or two fields")
        oid = _oid(item.children[0], "policyIdentifier")
        qualifiers: tuple[bytes, ...] = ()
        if len(item.children) == 2:
            quals = item.children[1]
            if not _universal(quals, 16) or not quals.constructed or not quals.children:
                raise MalformedExtension("policyQualifiers is not a non-empty SEQUENCE")
            qualifiers = tuple(q.raw for q in quals.children)
        if oid in seen:
            raise MalformedExtension(f"certificatePolicies lists {oid} more than once")
        seen.add(oid)
        out.append(PolicyInformation(oid, qualifiers))
    return tuple(out)


def parse_policy_mappings(
    ext: asn1core.Extension | None,
) -> tuple[tuple[str, str], ...] | None:
    """RFC 5280 section 4.2.1.5 as (issuerDomainPolicy, subjectDomainPolicy) pairs, in order."""
    if ext is None:
        return None
    node = _decode(ext, "policyMappings")
    if not _universal(node, 16) or not node.constructed or not node.children:
        raise MalformedExtension("policyMappings is not a non-empty SEQUENCE")
    pairs: list[tuple[str, str]] = []
    for item in node.children:
        if not _universal(item, 16) or len(item.children) != 2:
            raise MalformedExtension("a policy mapping is a SEQUENCE of two policy identifiers")
        pairs.append(
            (
                _oid(item.children[0], "issuerDomainPolicy"),
                _oid(item.children[1], "subjectDomainPolicy"),
            )
        )
    return tuple(pairs)


@dataclass(frozen=True, slots=True)
class PolicyConstraints:
    """RFC 5280 section 4.2.1.11: either field may be absent."""

    require_explicit_policy: int | None
    inhibit_policy_mapping: int | None


def parse_policy_constraints(ext: asn1core.Extension | None) -> PolicyConstraints | None:
    if ext is None:
        return None
    node = _decode(ext, "policyConstraints")
    if not _universal(node, 16) or not node.constructed:
        raise MalformedExtension("policyConstraints is not a SEQUENCE")
    require: int | None = None
    inhibit: int | None = None
    expect = 0
    for child in node.children:
        if _context(child, 0) and expect == 0:
            require = _integer(child, "requireExplicitPolicy")
            expect = 1
        elif _context(child, 1) and expect <= 1:
            inhibit = _integer(child, "inhibitPolicyMapping")
            expect = 2
        else:
            raise MalformedExtension("policyConstraints has an unexpected or misordered field")
    return PolicyConstraints(require, inhibit)


def parse_inhibit_any_policy(ext: asn1core.Extension | None) -> int | None:
    if ext is None:
        return None
    node = _decode(ext, "inhibitAnyPolicy")
    if not _universal(node, 2):
        raise MalformedExtension("inhibitAnyPolicy is not an INTEGER")
    return _integer(node, "inhibitAnyPolicy")
