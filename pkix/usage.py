"""Extended key usage along a path, under a verifier's policy: opt-in, and not RFC 5280.

RFC 5280 section 6 has no extended key usage step, and section 4.2.1.12 paragraph 1 expects the
extension "in general" only in end entity certificates, so an intermediate's EKU limiting the leaves
below it is a choice some verifiers make. This module answers, for a path and a purpose, what a named
verifier's policy would say, and never what RFC 5280 requires: `result.path_walk` does not call it,
and there is no default model, so a caller always says whose policy it is asking about.

Two halves, kept apart in every finding:

* The end entity certificate is judged by RFC 5280 sec. 4.2.1.12 under every model: paragraph 7 (a
  present extension limits the certificate to the purposes listed), paragraph 8 (anyExtendedKeyUsage,
  which both modelled verifiers accept in place of the purpose, although the paragraph lets an
  application refuse it), and paragraph 9 (keyUsage and extended key usage processed independently;
  the purpose must be consistent with both). Paragraph 9 is judged with the "Key usage bits that may
  be consistent" notes of paragraphs 13 to 18, serverAuth's as corrected by verified erratum 6414.
* Every other certificate, the trust anchor's included, is judged by the model: what the named
  verifier's own record says it does with a CA certificate's extended key usage. A CA certificate's
  keyUsage is reported and never decided here; keyCertSign is sec. 6.1.4(n), which is path_walk's.
"""

from __future__ import annotations

import enum
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

import asn1core
import asn1core.extensions

from . import _parse
from .anchors import TrustAnchor
from .errors import MalformedCertificate, MalformedExtension
from .extensions import key_usage, require_unique_extensions

__all__ = [
    "ANY_EXTENDED_KEY_USAGE",
    "GO_CRYPTO_X509",
    "ID_KP_CLIENT_AUTH",
    "ID_KP_CODE_SIGNING",
    "ID_KP_EMAIL_PROTECTION",
    "ID_KP_OCSP_SIGNING",
    "ID_KP_SERVER_AUTH",
    "ID_KP_TIME_STAMPING",
    "OPENSSL_VERIFY",
    "PurposeFinding",
    "PurposeVerdict",
    "VerifierModel",
    "path_permits_purpose",
]

EXTENDED_KEY_USAGE = "2.5.29.37"
# RFC 5280 sec. 4.2.1.12 para. 11 and 13 to 18.
ANY_EXTENDED_KEY_USAGE = "2.5.29.37.0"
ID_KP_SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
ID_KP_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
ID_KP_CODE_SIGNING = "1.3.6.1.5.5.7.3.3"
ID_KP_EMAIL_PROTECTION = "1.3.6.1.5.5.7.3.4"
ID_KP_TIME_STAMPING = "1.3.6.1.5.5.7.3.8"
ID_KP_OCSP_SIGNING = "1.3.6.1.5.5.7.3.9"

# "Key usage bits that may be consistent", RFC 5280 sec. 4.2.1.12 para. 13 to 18, read as: a keyUsage
# is consistent with the purpose when it asserts at least one of the bits named. Every note joins
# its bits with "and/or" or "or", so any one of them suffices; a bit outside the note does not make
# the purpose unusable (para. 9 asks for "a purpose consistent with both", and the named bit is
# still there). serverAuth is erratum 6414's "digitalSignature and/or (keyEncipherment or
# keyAgreement)"; whether keyEncipherment together with keyAgreement is excluded by that "or" is not
# judged. A purpose with no note is not judged at all.
_CONSISTENT_BITS: dict[str, tuple[frozenset[str], str]] = {
    ID_KP_SERVER_AUTH: (
        frozenset({"digitalSignature", "keyEncipherment", "keyAgreement"}),
        "RFC 5280 sec. 4.2.1.12 para. 13 as corrected by verified erratum 6414",
    ),
    ID_KP_CLIENT_AUTH: (
        frozenset({"digitalSignature", "keyAgreement"}),
        "RFC 5280 sec. 4.2.1.12 para. 14",
    ),
    ID_KP_CODE_SIGNING: (frozenset({"digitalSignature"}), "RFC 5280 sec. 4.2.1.12 para. 15"),
    ID_KP_EMAIL_PROTECTION: (
        frozenset({"digitalSignature", "nonRepudiation", "keyEncipherment", "keyAgreement"}),
        "RFC 5280 sec. 4.2.1.12 para. 16",
    ),
    ID_KP_TIME_STAMPING: (
        frozenset({"digitalSignature", "nonRepudiation"}),
        "RFC 5280 sec. 4.2.1.12 para. 17",
    ),
    ID_KP_OCSP_SIGNING: (
        frozenset({"digitalSignature", "nonRepudiation"}),
        "RFC 5280 sec. 4.2.1.12 para. 18",
    ),
}


class VerifierModel(enum.Enum):
    """Whose policy for a CA certificate's extended key usage `path_permits_purpose` applies.

    Each value's `source` is the verifier's own record the model was built from. NSS and Windows
    CryptoAPI are not modelled: their behaviour has not been read from a primary record.
    """

    #: Go `crypto/x509`. Every certificate from the leaf to the root is checked; a certificate with
    #: no extended key usage restricts nothing, anyExtendedKeyUsage makes it unrestricted, and one
    #: whose purposes are all unknown restricts to nothing.
    GO_CRYPTO_X509 = "go-crypto-x509"
    #: OpenSSL's verifier. A CA certificate's present extended key usage (without
    #: anyExtendedKeyUsage) must list the purpose only for the purposes sslclient (clientAuth),
    #: sslserver and nssslserver (serverAuth) and smimesign and smimeencrypt (emailProtection),
    #: trust anchors included; for every other purpose a CA certificate's is not looked at.
    OPENSSL_VERIFY = "openssl-verify"

    @property
    def source(self) -> str:
        return _SOURCES[self]


GO_CRYPTO_X509 = VerifierModel.GO_CRYPTO_X509
OPENSSL_VERIFY = VerifierModel.OPENSSL_VERIFY

_SOURCES = {
    VerifierModel.GO_CRYPTO_X509: (
        "Go crypto/x509, go1.27.4: Certificate.Verify documentation (Extended Key Usage values are"
        " enforced nested down a chain, which it says is not specified but common practice;"
        " VerifyOptions.KeyUsages accepts a chain that allows any listed value) and"
        " checkChainForKeyUsage in src/crypto/x509/verify.go. Any equivalence Go draws between"
        " serverAuth and the Server Gated Crypto OIDs is not modelled."
    ),
    VerifierModel.OPENSSL_VERIFY: (
        "OpenSSL 3.4 openssl-verification-options: CA certificates need no EKU, but for the purposes"
        " sslclient (clientAuth), sslserver and nssslserver (serverAuth), smimesign and"
        " smimeencrypt (emailProtection) any present EKU not containing anyExtendedKeyUsage must"
        " contain the respective EKU, checked even for trust anchor certificates. The Server Gated"
        " Crypto OIDs that page says sslserver also accepts are not named there and are not"
        " modelled."
    ),
}

# The purposes for which OpenSSL's page says it checks a CA certificate's extended key usage.
_OPENSSL_CA_CHECKED = frozenset({ID_KP_SERVER_AUTH, ID_KP_CLIENT_AUTH, ID_KP_EMAIL_PROTECTION})

type Role = Literal["leaf", "ca", "anchor"]
type Outcome = Literal["unrestricted", "any", "permits", "excludes", "not-checked"]
type KeyUsageConsistency = Literal["consistent", "inconsistent", "not-judged", "not-applicable"]


@dataclass(frozen=True, slots=True)
class PurposeFinding:
    """What one certificate's extended key usage says about the purpose, and why.

    `outcome`: "unrestricted" (no extended key usage extension), "any" (it lists
    anyExtendedKeyUsage), "permits" (it lists the purpose), "excludes" (it lists neither), or
    "not-checked" (the model does not look at this certificate for this purpose; the extension is
    still decoded and reported). `key_usage_consistency` is the leaf's sec. 4.2.1.12 para. 9
    judgement and None for every other certificate: "not-applicable" when the leaf lacks keyUsage or
    extended key usage (para. 9 is about a certificate that "contains both"), "not-judged" when
    para. 13 to 18 give the purpose no key usage note.
    """

    position: int
    role: Role
    extended_key_usage: tuple[str, ...] | None
    any_extended_key_usage: bool
    key_usage: frozenset[str] | None
    outcome: Outcome
    key_usage_consistency: KeyUsageConsistency | None
    reason: str

    @property
    def blocks(self) -> bool:
        """Whether this finding alone makes the purpose not permitted."""
        return self.outcome == "excludes" or self.key_usage_consistency == "inconsistent"


@dataclass(frozen=True, slots=True)
class PurposeVerdict:
    """`path_permits_purpose`'s answer: `permitted` and the per-certificate findings behind it."""

    permitted: bool
    purpose: str
    model: VerifierModel
    findings: tuple[PurposeFinding, ...]
    source: str


def _read(value: object, what: str) -> asn1core.Certificate:
    if isinstance(value, asn1core.Certificate):
        return value
    if isinstance(value, bytes):
        try:
            return _parse.parse_certificate(value)
        except asn1core.Asn1Error as exc:
            raise MalformedCertificate(f"{what} is not a DER certificate: {exc}") from exc
    raise TypeError(
        f"{what} must be DER bytes or an asn1core.Certificate, not {type(value).__name__}"
    )


def _extended_key_usage(certificate: asn1core.Certificate) -> tuple[str, ...] | None:
    extension = certificate.extension(EXTENDED_KEY_USAGE)
    if extension is None:
        return None
    try:
        purposes = asn1core.extensions.parse_extended_key_usage(extension.value)
    except asn1core.Asn1Error as exc:
        raise MalformedExtension(f"extKeyUsage: {exc}") from exc
    return tuple(".".join(str(arc) for arc in oid) for oid in purposes)


def _eku_outcome(eku: tuple[str, ...] | None, purpose: str) -> tuple[Outcome, str]:
    if eku is None:
        return "unrestricted", "no extended key usage extension: no purpose is excluded"
    if ANY_EXTENDED_KEY_USAGE in eku:
        return "any", "lists anyExtendedKeyUsage, which the model accepts in place of the purpose"
    if purpose in eku:
        return "permits", "lists the purpose"
    return "excludes", "lists neither the purpose nor anyExtendedKeyUsage"


def _key_usage_consistency(
    usage: frozenset[str] | None, eku: tuple[str, ...] | None, purpose: str
) -> tuple[KeyUsageConsistency, str]:
    if usage is None or eku is None:
        return (
            "not-applicable",
            "sec. 4.2.1.12 para. 9 applies to a certificate with both keyUsage and extended key usage",
        )
    note = _CONSISTENT_BITS.get(purpose)
    if note is None:
        return "not-judged", "sec. 4.2.1.12 para. 13 to 18 give this purpose no key usage note"
    bits, cite = note
    if usage & bits:
        return "consistent", f"keyUsage asserts {', '.join(sorted(usage & bits))} ({cite})"
    return (
        "inconsistent",
        f"keyUsage asserts none of {', '.join(sorted(bits))}, so no use is consistent with both"
        f" extensions ({cite}; sec. 4.2.1.12 para. 9)",
    )


def _checked(model: VerifierModel, purpose: str) -> bool:
    """Whether the model looks at a CA certificate's (or the trust anchor's) extended key usage."""
    if model is VerifierModel.GO_CRYPTO_X509:
        return True
    return purpose in _OPENSSL_CA_CHECKED


def _finding(
    certificate: asn1core.Certificate,
    position: int,
    role: Role,
    purpose: str,
    model: VerifierModel,
) -> PurposeFinding:
    require_unique_extensions(certificate.extensions, "a certificate")
    eku = _extended_key_usage(certificate)
    usage = key_usage(certificate)
    any_eku = eku is not None and ANY_EXTENDED_KEY_USAGE in eku
    consistency: KeyUsageConsistency | None = None
    if role == "leaf":
        outcome, reason = _eku_outcome(eku, purpose)
        reason = f"end entity, sec. 4.2.1.12 para. 7 and 8: {reason}"
        consistency, why = _key_usage_consistency(usage, eku, purpose)
        reason = f"{reason}; {why}"
    elif _checked(model, purpose):
        outcome, reason = _eku_outcome(eku, purpose)
        reason = f"{model.value} checks this {role} certificate: {reason}"
    else:
        outcome = "not-checked"
        reason = f"{model.value} does not check a {role} certificate's extended key usage for this purpose"
    return PurposeFinding(position, role, eku, any_eku, usage, outcome, consistency, reason)


def path_permits_purpose(
    path: Sequence[bytes | asn1core.Certificate],
    purpose: str,
    *,
    model: VerifierModel,
    anchor: TrustAnchor | bytes | asn1core.Certificate | None = None,
) -> PurposeVerdict:
    """Whether every certificate's extended key usage permits a purpose, under a verifier's model.

    An opt-in verifier policy, not RFC 5280 section 6, which has no extended key usage step;
    RFC 5280 sec. 4.2.1.12 para. 1 says the extension "in general" appears only in end entity
    certificates.
    `path` is the certificates leaf first (DER or `asn1core.Certificate`), as `chain.Path` orders them;
    `purpose` is a dotted KeyPurposeId; `model` names the verifier and has no default. `anchor`, when
    given, is judged after the path as the model judges a trust anchor; a `TrustAnchor` loaded without
    a certificate has no extensions to read and is reported "not-checked".

    The leaf is judged by sec. 4.2.1.12 para. 7 to 9 under every model, anyExtendedKeyUsage accepted
    (para. 8 permits refusing it; neither modelled verifier does). Every other certificate is judged
    by the model, and its keyUsage is reported, not decided. `permitted` is False when any finding
    is "excludes" or the leaf's keyUsage is "inconsistent".

    Raises `TypeError` for a model that is not a `VerifierModel` or a certificate of the wrong type,
    `ValueError` for an empty path or a purpose that is not a dotted OID or is anyExtendedKeyUsage
    itself (a wildcard, not a purpose to check for), `MalformedCertificate` for bytes that are not a
    certificate and `MalformedExtension` for an extended key usage or keyUsage that does not decode or
    a certificate that repeats an extension (RFC 5280 sec. 4.2).
    """
    if not isinstance(model, VerifierModel):
        raise TypeError(f"model must be a usage.VerifierModel, not {type(model).__name__}")
    asn1core.extensions.parse_oid_string(purpose)
    if purpose == ANY_EXTENDED_KEY_USAGE:
        raise ValueError(
            "anyExtendedKeyUsage is not a purpose to check for: name the purpose the key is for"
        )
    if isinstance(path, (bytes, asn1core.Certificate)) or not path:
        raise ValueError("path must be a non-empty sequence of certificates, the leaf first")
    findings = [
        _finding(
            _read(value, f"path certificate {position}"),
            position,
            "leaf" if position == 0 else "ca",
            purpose,
            model,
        )
        for position, value in enumerate(path)
    ]
    if anchor is not None:
        position = len(findings)
        certificate: bytes | asn1core.Certificate | None
        certificate = anchor.certificate if isinstance(anchor, TrustAnchor) else anchor
        if certificate is None:
            findings.append(
                PurposeFinding(
                    position,
                    "anchor",
                    None,
                    False,
                    None,
                    "not-checked",
                    None,
                    "the trust anchor was loaded without a certificate: no extensions to read",
                )
            )
        else:
            findings.append(
                _finding(_read(certificate, "the trust anchor"), position, "anchor", purpose, model)
            )
    return PurposeVerdict(
        permitted=not any(finding.blocks for finding in findings),
        purpose=purpose,
        model=model,
        findings=tuple(findings),
        source=model.source,
    )
