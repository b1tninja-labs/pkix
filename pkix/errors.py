"""The named failures pkix raises on purpose.

A verifier that answers `False` for every way a signature can fail throws away the one fact a caller
needs: whether the signature is wrong, whether the algorithm is one this library does not do, or
whether a policy declined to look. The classes below keep those apart, and every one of them is a
`PkixError`, so one `except` catches what pkix refuses without catching a bug.
"""

from __future__ import annotations

__all__ = [
    "InvalidReferenceIdentifier",
    "KeyUsageInconsistent",
    "MalformedAlgorithm",
    "MalformedCabinet",
    "MalformedCertificate",
    "MalformedExtension",
    "PathSearchLimit",
    "PkixError",
    "PkixLimitExceeded",
    "SignatureInvalid",
    "SignaturePolicyRefused",
    "SignatureUnsupported",
    "UnsignedCertificate",
    "UnsupportedCabinet",
    "UnsupportedConstraint",
]


class PkixError(Exception):
    """Base class for everything pkix raises deliberately."""


class MalformedCertificate(PkixError, ValueError):
    """The bytes are not a DER certificate. The `asn1core` error that said so is the `__cause__`."""


class MalformedAlgorithm(PkixError, ValueError):
    """An AlgorithmIdentifier or SubjectPublicKeyInfo that breaks the document defining its algorithm.

    Examples: ECDSA parameters present where RFC 5758 section 3.2 says they MUST be omitted, an
    EC key whose point starts with an octet RFC 5480 section 2.2 says MUST be rejected, an
    RSASSA-PSS trailerField other than 1.
    """


class SignatureInvalid(PkixError):
    """The signature does not verify, or the certificate contradicts itself about how it is signed."""


class SignatureUnsupported(PkixError):
    """A signature or key algorithm this version of pkix does not verify.

    That is a statement about pkix and not about the certificate: do not read it as "forged", and do
    not read it as "fine". A path containing it has not been validated.
    """


class UnsignedCertificate(SignatureUnsupported):
    """The signature algorithm is id-alg-unsigned, which RFC 9925 section 4 says is always invalid.

    A subclass of `SignatureUnsupported` because RFC 9925 section 4 recommends treating the
    placeholder as an unrecognised algorithm; it is its own class so a caller that wants to
    classify a locally configured unsigned certificate can tell it from an unknown OID.
    """


class SignaturePolicyRefused(PkixError):
    """The signature may well be genuine, but the signature policy in force refuses the algorithm.

    A 1024-bit RSA key or a SHA-1 digest under the default policy lands here. The caller who needs to
    verify history passes a more permissive `sigwire[verify]` policy and gets the answer with the refusal
    reported rather than silently waived.
    """


class MalformedExtension(PkixError, ValueError):
    """An extension's value does not have the syntax its defining document gives it.

    Raised by `pkix.extensions` and `pkix.names` when a decoder is handed bytes that are not a
    well-formed value of the extension's type. A caller must not read it as "the extension is
    absent": a path with a malformed extension has not been validated.
    """


class InvalidReferenceIdentifier(PkixError, ValueError):
    """The host a caller asked a certificate to match is not an FQDN or an IP address (RFC 9525 section 6.1).

    Raised by `pkix.identity` before any certificate is read. It is the caller's input that is wrong,
    which is why it is an exception and not a mismatch: "no match" is a statement about the certificate.
    """


class UnsupportedConstraint(PkixError):
    """A name constraint this version of pkix cannot evaluate, so it refuses instead of guessing.

    RFC 5280 section 4.2.1.10 says that where a critical name constraint covers a name form that
    appears in a later certificate, the application "MUST either process the constraint or reject the
    certificate". This is the rejection, and it is distinct from "the name violates the constraint".
    """


class PathSearchLimit(PkixError):
    """Candidate path discovery stopped at a bound of `chain.Limits` before it could finish.

    A hostile pool of intermediates can describe more candidate paths than any verifier should try
    (n certificates sharing one name give n! orderings). The search is bounded, and this is the
    bound being hit: it is a statement about the search and not about the certificates, so a caller
    must not read it as "no path exists" and must not read it as "a path exists". `limit` names the
    bound (`max_paths` or `max_nodes`) and `value` is its setting.
    """

    def __init__(self, limit: str, value: int, detail: str = "") -> None:
        self.limit = limit
        self.value = value
        message = f"candidate path search stopped at Limits.{limit} = {value}"
        super().__init__(f"{message}: {detail}" if detail else message)


class MalformedCabinet(PkixError, ValueError):
    """The bytes break the Microsoft Cabinet Format: a wrong signature, a size that disagrees with
    the input, a record or CFDATA block past the end, a failed checksum, an MSZIP block that does
    not inflate to its stated size. Raised by `pkix.cab`; nothing in the cabinet has been read.
    """


class UnsupportedCabinet(PkixError):
    """A well-formed cabinet that `pkix.cab` does not read: one of a multi-cabinet set, LZX or
    Quantum compression, a name whose octets depend on a locale. A statement about pkix, not about
    the cabinet.
    """


class PkixLimitExceeded(PkixError):
    """The input is larger than a bound pkix applies before doing the work, so it refuses.

    The bound is pkix's and not the document's: RFC 5280 section 6.2 lets an implementation "further
    limit" what it processes, and an attacker-chosen bag of certificates needs one before it is worth
    a quadratic search. Distinct from `MalformedCertificate`: nothing here is wrong with any one
    certificate, and a caller that raises the limit gets an answer.
    """


class KeyUsageInconsistent(MalformedExtension):
    """A well-formed keyUsage that the document defining the subject key's algorithm forbids.

    keyEncipherment on an id-ecPublicKey key (RFC 8813 section 3), digitalSignature on an X25519
    key or keyAgreement on an Ed25519 key (RFC 9295 section 3). Raised by
    `pkix.extensions.check_key_usage_consistency`. A subclass of `MalformedExtension` so that a
    caller already refusing a bad keyUsage refuses this too; its own class because the value
    decodes and it is the combination with the key that is wrong.
    """


class MalformedTrustAnchor(PkixError, ValueError):
    """Trust anchor information that is not what RFC 5914 says it is, so it is refused at load.

    Raised by `pkix.anchors.load_trust_anchor_info` and `load_trust_anchor_choice` for bytes that are
    not DER, a TrustAnchorInfo whose fields are missing, misordered or of the wrong type, a version
    other than the v1 that RFC 5914 sec. 2.1 defines, and for a TrustAnchorInfo that breaks one of the
    document's MUSTs (an empty taName, an embedded certificate whose subject, key or key identifier
    disagrees with the TrustAnchorInfo, policy qualifiers in policySet). An anchor that cannot be read
    is never loaded as one that constrains nothing.
    """


class UnusableTrustAnchor(PkixError, ValueError):
    """A well-formed TrustAnchorInfo that RFC 5914 says cannot validate a certification path.

    RFC 5914 sec. 2.5: when certPath is absent "the trust anchor cannot be used to validate the
    signature on an X.509 certificate". pkix's `TrustAnchor` exists only for RFC 5280 path
    validation, so such an anchor is refused at load rather than loaded without a name.
    """


__all__ += ["MalformedTrustAnchor", "UnusableTrustAnchor"]
