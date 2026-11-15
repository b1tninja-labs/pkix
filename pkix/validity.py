"""Basic certificate processing, RFC 5280 section 6.1.3 step (a): signature and validity period.

Step (a)(1) is `check_signature`: "The signature on the certificate can be verified using
working_public_key_algorithm, the working_public_key, and the working_public_key_parameters."
Step (a)(2) is `check_validity`: "The certificate validity period includes the current time."
Step (a)(3), revocation, is `revocation.status_of`; step (a)(4), the issuer name, is `chain`.

The arithmetic of step (a)(1) is `sigwire[verify]`'s (verify-only RSA, ECDSA, Ed25519, Ed448 and
ML-DSA-44, -65 and -87 over integers and bytes); this module reads the certificate with `asn1core`, decides which verification the
signatureAlgorithm asks for, and refuses everything it cannot decide. `cryptography` is not used.

This cited section 6.2 until 2026-11-07; section 6.2 is "Using the Path Validation Algorithm", and the
per-certificate checks are step (a) of section 6.1.3 (outline and text read through rfclib).
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass
from typing import Literal

import asn1core
import asn1core.keys
import sigwire.verify

from . import _algorithms as alg
from . import _parse
from .errors import (
    MalformedAlgorithm,
    MalformedCertificate,
    SignatureInvalid,
    SignaturePolicyRefused,
    SignatureUnsupported,
)

__all__ = [
    "SignatureResult",
    "ValidityResult",
    "check_signature",
    "check_signature_with_spki",
    "check_signed_data",
    "check_validity",
]

type CertificateInput = bytes | asn1core.Certificate


def _certificate(value: object, role: str) -> asn1core.Certificate:
    if isinstance(value, asn1core.Certificate):
        return value
    if isinstance(value, bytes):
        try:
            return _parse.parse_certificate(value)
        except asn1core.Asn1Error as exc:
            raise MalformedCertificate(f"{role} is not a DER certificate: {exc}") from exc
    raise TypeError(
        f"{role} must be DER bytes or an asn1core.Certificate, not {type(value).__name__}"
    )


@dataclass(frozen=True, slots=True)
class ValidityResult:
    """The answer to RFC 5280 section 6.1.3 step (a)(2), with the facts it was decided from."""

    ok: bool
    reason: Literal["ok", "not_yet_valid", "expired"]
    at: datetime.datetime
    not_before: datetime.datetime
    not_after: datetime.datetime
    #: notAfter is 99991231235959Z, which RFC 5280 section 4.1.2.5 reads as "no well-defined
    #: expiration date": the certificate cannot expire, and nothing here says its status is kept.
    no_expiration: bool
    #: Why the dates are spelled against section 4.1.2.5, or None. Described and not refused: it
    #: constrains issuance, and real CAs have issued such certificates.
    encoding_issue: str | None


def check_validity(cert: CertificateInput, at: datetime.datetime) -> ValidityResult:
    """RFC 5280 section 6.1.3 step (a)(2): the validity period includes the current time.

    The period "is the period of time from notBefore through notAfter, inclusive" (section
    4.1.2.5), so `at == notBefore` and `at == notAfter` are both valid, and one second either side
    is not. The clock is `at`: this function never reads one, so every boundary is testable without
    sleeping, and a caller validating at a past instant says so in the argument.

    `at` must be timezone-aware; a naive datetime raises `ValueError`, because guessing a zone
    decides a certificate's validity by up to a day. A document that is not a DER certificate
    raises `MalformedCertificate`.
    """
    if not isinstance(at, datetime.datetime):
        raise TypeError(f"at must be a datetime, not {type(at).__name__}")
    if at.tzinfo is None or at.utcoffset() is None:
        raise ValueError("at must be timezone-aware: a naive datetime has no instant to compare")
    certificate = _certificate(cert, "cert")
    window = certificate.validity
    if at < window.not_before:
        reason: Literal["ok", "not_yet_valid", "expired"] = "not_yet_valid"
    elif at > window.not_after:
        reason = "expired"
    else:
        reason = "ok"
    return ValidityResult(
        ok=reason == "ok",
        reason=reason,
        at=at,
        not_before=window.not_before,
        not_after=window.not_after,
        no_expiration=window.not_after == asn1core.NO_EXPIRATION,
        encoding_issue=asn1core.validity_encoding_issue(certificate.raw),
    )


@dataclass(frozen=True, slots=True)
class SignatureResult:
    """What a successful signature check established. Failure is an exception, never a result."""

    #: The signatureAlgorithm OID, dotted.
    algorithm: str
    #: One of "rsa-pkcs1v15", "rsa-pss", "ecdsa", "ed25519", "ed448", "dsa", "ml-dsa-44",
    #: "ml-dsa-65", "ml-dsa-87".
    scheme: str
    hash_name: str | None
    #: "RSA-2048", "P-256", "Ed25519", "Ed448", "ML-DSA-44": the issuer key that verified it.
    key: str
    #: The hash is one the policy in force reports as deprecated (only possible under a looser
    #: policy than the default).
    deprecated: bool


def _inner_signature_algorithm(certificate: asn1core.Certificate) -> bytes:
    """TBSCertificate.signature, RFC 5280 section 4.1.2.3, as the TLV that arrived.

    Read with `lenient_values=True`: the signature covers the stored octets (section 4.1.1.3), and
    only this one AlgorithmIdentifier is taken out of them, as raw bytes that `check_signed_data`
    then decodes strictly. A value elsewhere in the TBS that breaks its type's alphabet (an `&` in
    a PrintableString) is a defect the caller chose to accept when it parsed the certificate with
    `asn1core.parse_certificate(..., lenient_values=True)`; it must not make an intact signature
    unverifiable. Structure is still DER: an encoding fault is refused.
    """
    try:
        tbs, _ = asn1core.decode(certificate.tbs_certificate, der=True, lenient_values=True)
    except asn1core.Asn1Error as exc:  # pragma: no cover - parse_certificate already decoded it
        raise MalformedCertificate(f"tbsCertificate is not DER: {exc}") from exc
    fields = list(tbs.children)
    if fields and fields[0].tag.is_context(0):
        fields.pop(0)
    return fields[1].raw  # serialNumber, then signature


def check_signature(
    cert: CertificateInput,
    issuer: CertificateInput,
    *,
    policy: sigwire.verify.Policy = sigwire.verify.DEFAULT,
) -> SignatureResult:
    """RFC 5280 section 6.1.3 step (a)(1): `cert`'s signature verifies under `issuer`'s key.

    The signature covers "the ASN.1 DER encoded tbsCertificate" (section 4.1.1.3), which is the
    stored slice `asn1core` kept and never a re-encoding. The issuer contributes only its
    subjectPublicKeyInfo: matching names (step (a)(4)), constraints and key usage are other rows.

    Returns a `SignatureResult` when the signature is genuine. Otherwise it raises, and which class
    is the answer: `SignatureInvalid` (does not verify, or the certificate's two signature
    algorithm fields disagree, which section 4.1.1.2 forbids), `SignatureUnsupported` (an algorithm
    pkix does not verify, including RFC 9925's id-alg-unsigned as `UnsignedCertificate`),
    `SignaturePolicyRefused` (`policy` declines the key size, curve or hash) and
    `MalformedAlgorithm` (parameters or a key that break the document defining them).

    `policy` is a `sigwire.verify.Policy`; the default refuses RSA under 2048 bits and SHA-1.
    """
    return check_signature_with_spki(
        cert, _certificate(issuer, "issuer").subject_public_key_info, policy=policy
    )


def check_signature_with_spki(
    cert: CertificateInput,
    spki: bytes,
    *,
    policy: sigwire.verify.Policy = sigwire.verify.DEFAULT,
    parameters: asn1core.keys.DsaParameters | None = None,
) -> SignatureResult:
    """`check_signature` for an issuer given as a stored SubjectPublicKeyInfo.

    RFC 5280 section 6.1.1(d) lets a trust anchor be a name and a key rather than a certificate,
    and section 6.1.3 step (a)(1) only ever needs the key, so a trust anchor verifies through here.
    `parameters` is working_public_key_parameters (section 6.1.4(e)): used only when `spki` is a
    DSA key that omits its own.
    """
    certificate = _certificate(cert, "cert")
    return check_signed_data(
        certificate.tbs_certificate,
        certificate.signature_algorithm_raw,
        _inner_signature_algorithm(certificate),
        certificate.signature_value,
        spki,
        policy=policy,
        what="certificate",
        parameters=parameters,
    )


def check_signed_data(
    signed: bytes,
    outer_algorithm: bytes,
    inner_algorithm: bytes,
    signature: bytes,
    spki: bytes,
    *,
    policy: sigwire.verify.Policy = sigwire.verify.DEFAULT,
    what: str = "certificate",
    parameters: asn1core.keys.DsaParameters | None = None,
) -> SignatureResult:
    """The signature check shared by certificates (RFC 5280 section 4.1.1) and CRLs (section 5.1.1).

    Both are `SEQUENCE { tbs, signatureAlgorithm, signatureValue }` where the algorithm repeats the
    one inside the signed part, and both say the two "MUST contain the same algorithm identifier".

    DSA (RFC 3279 section 2.2.2, RFC 5758 section 3.1) is verified by `sigwire.verify.dsa`, which
    `sigwire.verify.DEFAULT` refuses (`SignaturePolicyRefused`) and `sigwire.verify.LEGACY`
    admits, flagged deprecated (PORTFOLIO.md section 9 item 15). A DSA key that omits its
    parameters takes `parameters`, the inherited working_public_key_parameters of RFC 5280
    section 6.1.4(e); with none, it cannot be checked and is `MalformedAlgorithm`, as RFC 3279
    section 2.3.2 says a client "MUST reject" a key whose parameters are not available.
    """
    # RFC 5280 section 4.1.1.2: the outer field "MUST contain the same algorithm identifier as the
    # signature field in the sequence tbsCertificate". Byte equality is the strict reading; a CA
    # that spells NULL parameters differently in the two places is refused rather than excused.
    if outer_algorithm != inner_algorithm:
        raise SignatureInvalid(
            f"signatureAlgorithm differs from the signature field inside the {what} "
            "(RFC 5280 section 4.1.1.2)"
        )
    scheme = alg.decode_signature_algorithm(outer_algorithm)
    key = alg.decode_public_key(spki)
    if isinstance(key, alg.DsaKey) and key.parameters is None:
        if parameters is None:
            raise MalformedAlgorithm(
                "the DSA key omits its parameters and none are inherited "
                "(RFC 3279 section 2.3.2, RFC 5280 section 6.1.4(e))"
            )
        key = alg.DsaKey(key.y, parameters)

    try:
        valid, description = _verify(scheme, key, signed, signature, policy)
    except sigwire.verify.PolicyRefusal as exc:
        raise SignaturePolicyRefused(str(exc)) from exc
    except sigwire.verify.Unsupported as exc:
        raise SignatureUnsupported(str(exc)) from exc
    except sigwire.verify.MalformedInput as exc:
        raise MalformedAlgorithm(f"issuer key unusable for {scheme.scheme}: {exc}") from exc
    if not valid:
        raise SignatureInvalid(f"the {scheme.scheme} signature does not verify under {description}")

    rule = policy.rules.get(_POLICY_NAMES[scheme.scheme])
    return SignatureResult(
        algorithm=scheme.algorithm.oid,
        scheme=scheme.scheme,
        hash_name=scheme.hash_name,
        key=description,
        deprecated=(
            rule is not None
            and scheme.hash_name is not None
            and scheme.hash_name in rule.deprecated_hashes
        ),
    )


_POLICY_NAMES = {
    alg.RSA_PKCS1V15: sigwire.verify.policy.RSA_PKCS1V15,
    alg.RSA_PSS: sigwire.verify.policy.RSA_PSS,
    alg.ECDSA: sigwire.verify.policy.ECDSA,
    alg.ED25519: sigwire.verify.policy.ED25519,
    alg.ED448: sigwire.verify.policy.ED448,
    alg.DSA: sigwire.verify.policy.DSA,
    alg.ML_DSA_44: sigwire.verify.policy.ML_DSA_44,
    alg.ML_DSA_65: sigwire.verify.policy.ML_DSA_65,
    alg.ML_DSA_87: sigwire.verify.policy.ML_DSA_87,
}

# RFC 9881 section 2: the three parameter sets, each verified by its own sigwire function.
_ML_DSA_VERIFIERS = {
    alg.ML_DSA_44: ("ML-DSA-44", sigwire.verify.mldsa.verify_mldsa44),
    alg.ML_DSA_65: ("ML-DSA-65", sigwire.verify.mldsa.verify_mldsa65),
    alg.ML_DSA_87: ("ML-DSA-87", sigwire.verify.mldsa.verify_mldsa87),
}


def _check_pss_restriction(scheme: alg.SignatureScheme, restriction: alg.PssParameters) -> None:
    """RFC 4055 section 3.3, case 3: an id-RSASSA-PSS key that carries RSASSA-PSS-params.

    The fetched text: "all parameters in the signature structure algorithm identifier MUST match
    the parameters in the key structure algorithm identifier except the saltLength field. The
    saltLength field in the signature parameters MUST be greater or equal to that in the key
    parameters field." Section 1.2 says the same of the hash, mask generation function and trailer
    field. "Match" is compared on the values read with their defaults, because section 3.1 makes
    an absent field and the explicit default the same value for a validator; trailerField is 1 on
    both sides or the parameters were already refused. Cases 1 and 2 (an rsaEncryption key, or
    id-RSASSA-PSS with parameters absent) need no validation and never reach here.

    A mismatch raises `SignatureInvalid`, not `MalformedAlgorithm`: each AlgorithmIdentifier is
    well formed on its own terms (that is what `MalformedAlgorithm` is for), and what fails is that
    this key may not verify this signature, the same verdict as a key of another family.
    """
    if scheme.hash_name != restriction.hash_name:
        raise SignatureInvalid(
            f"RSASSA-PSS hash {scheme.hash_name} differs from the key's {restriction.hash_name} "
            "(RFC 4055 section 3.3)"
        )
    if scheme.mgf_hash != restriction.mgf_hash:
        raise SignatureInvalid(
            f"RSASSA-PSS MGF1 hash {scheme.mgf_hash} differs from the key's "
            f"{restriction.mgf_hash} (RFC 4055 section 3.3)"
        )
    if scheme.salt_length is None or scheme.salt_length < restriction.salt_length:
        raise SignatureInvalid(
            f"RSASSA-PSS saltLength {scheme.salt_length} is below the key's "
            f"{restriction.salt_length} (RFC 4055 section 3.3)"
        )


def _verify(
    scheme: alg.SignatureScheme,
    key: alg.PublicKey,
    message: bytes,
    signature: bytes,
    policy: sigwire.verify.Policy,
) -> tuple[bool, str]:
    """Run the verification `scheme` names against `key`; a key of another family cannot verify."""
    if scheme.scheme in (alg.RSA_PKCS1V15, alg.RSA_PSS):
        if isinstance(key, alg.RsaPssKey) and scheme.scheme == alg.RSA_PKCS1V15:
            # RFC 4055 section 1.2: for an id-RSASSA-PSS key "the certificate user MUST only use the
            # certified RSA public key for RSASSA-PSS operations".
            raise SignatureInvalid(
                "rsa-pkcs1v15 signature but the issuer key is id-RSASSA-PSS, which RFC 4055 "
                "section 1.2 restricts to RSASSA-PSS"
            )
        if not isinstance(key, (alg.RsaKey, alg.RsaPssKey)):
            raise SignatureInvalid(f"{scheme.scheme} signature but the issuer key is not RSA")
        if scheme.hash_name is None:
            raise MalformedAlgorithm(f"{scheme.scheme} signature algorithm names no hash")
        description = f"RSA-{key.n.bit_length()}"
        if scheme.scheme == alg.RSA_PKCS1V15:
            return (
                sigwire.verify.rsa.verify_pkcs1v15(
                    key.n, key.e, message, signature, scheme.hash_name, policy=policy
                ),
                description,
            )
        if scheme.salt_length is None:
            raise MalformedAlgorithm("RSASSA-PSS signature algorithm names no salt length")
        if isinstance(key, alg.RsaPssKey) and key.restriction is not None:
            _check_pss_restriction(scheme, key.restriction)
        return (
            sigwire.verify.rsa.verify_pss(
                key.n,
                key.e,
                message,
                signature,
                scheme.hash_name,
                salt_length=scheme.salt_length,
                mgf_hash=scheme.mgf_hash,
                policy=policy,
            ),
            description,
        )
    if scheme.scheme == alg.ECDSA:
        if not isinstance(key, alg.EcKey):
            raise SignatureInvalid("ecdsa signature but the issuer key is not an EC key")
        if scheme.hash_name is None:
            raise MalformedAlgorithm("ecdsa signature algorithm names no hash")
        pair = alg.decode_ecdsa_signature(signature)
        if pair is None:
            return False, key.curve
        digest = sigwire.verify.hashes.lookup(scheme.hash_name).digest(message)
        return (
            sigwire.verify.ecdsa.verify(
                key.curve,
                key.x,
                key.y,
                digest,
                pair[0],
                pair[1],
                hash_name=scheme.hash_name,
                policy=policy,
            ),
            key.curve,
        )
    if scheme.scheme == alg.DSA:
        if not isinstance(key, alg.DsaKey) or key.parameters is None:
            raise SignatureInvalid("dsa signature but the issuer key is not a DSA key")
        if scheme.hash_name is None:  # pragma: no cover - every DSA identifier names its hash
            raise MalformedAlgorithm("dsa signature algorithm names no hash")
        domain = key.parameters
        description = f"DSA-{domain.p.bit_length()}/{domain.q.bit_length()}"
        pair = alg.decode_dss_signature(signature)
        if pair is None:
            return False, description
        digest = sigwire.verify.hashes.lookup(scheme.hash_name).digest(message)
        return (
            sigwire.verify.dsa.verify(
                domain.p,
                domain.q,
                domain.g,
                key.y,
                digest,
                pair[0],
                pair[1],
                hash_name=scheme.hash_name,
                policy=policy,
            ),
            description,
        )
    if scheme.scheme == alg.ED448:
        # RFC 8410 section 3 names EdDSA "in pure mode": Ed448 with phflag 0 and an empty context
        # (RFC 8032 section 5.2), checked by section 5.2.7 inside `sigwire.verify.eddsa`.
        if not isinstance(key, alg.Ed448Key):
            raise SignatureInvalid("ed448 signature but the issuer key is not Ed448")
        return (
            sigwire.verify.eddsa.verify_ed448(key.public, message, signature, policy=policy),
            "Ed448",
        )
    if scheme.scheme in _ML_DSA_VERIFIERS:
        # RFC 9881 section 3: the signature is computed over the DER TBSCertificate/TBSCertList
        # and "The optional context string (ctx) ... is left to its default value: the empty
        # string", i.e. pure ML-DSA (FIPS 204 Algorithm 3), sigwire's default context. A signature
        # whose length is not the parameter set's (FIPS 204 Table 2: 2420, 3309, 4627 octets) is
        # False inside sigwire, and a backend without ML-DSA is sigwire's `Unsupported`, which is
        # `SignatureUnsupported` here. The key must be of the signature's own parameter set: an
        # ML-DSA-65 signature under an ML-DSA-44 key is no signature of that key.
        parameter_set, verifier = _ML_DSA_VERIFIERS[scheme.scheme]
        if not isinstance(key, alg.MlDsaKey) or key.parameter_set != parameter_set:
            raise SignatureInvalid(
                f"{scheme.scheme} signature but the issuer key is not {parameter_set}"
            )
        return verifier(key.public, message, signature, policy=policy), key.parameter_set
    if not isinstance(key, alg.Ed25519Key):
        raise SignatureInvalid("ed25519 signature but the issuer key is not Ed25519")
    return (
        sigwire.verify.eddsa.verify_ed25519(key.public, message, signature, policy=policy),
        "Ed25519",
    )
