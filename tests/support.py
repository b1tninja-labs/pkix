"""Synthetic certificates for the signature tests, built with `asn1core.build` (dev-only signer).

pkix never signs, so every certificate here is signed by a different implementation than the one
under test, which is what makes a pass mean something. The structure (TBSCertificate, Name,
SubjectPublicKeyInfo, AlgorithmIdentifier, extensions) is `asn1core.build`'s; `cryptography` is
only the key holder: it supplies the public numbers and the signature octets. Nothing in `pkix/`
imports this module or `cryptography`.
"""

from __future__ import annotations

import datetime
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

import asn1core
import asn1core.build
from asn1core.build import ExtensionSpec
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, padding, rsa

NOT_BEFORE = datetime.datetime(2024, 1, 1)

type PrivateKey = (
    rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey | dsa.DSAPrivateKey
)

# Signature AlgorithmIdentifiers by hash name: RSA PKCS #1 v1.5 with NULL parameters, ECDSA and
# DSA with the parameters absent, Ed25519 with the parameters absent (docs/rfc-map.md lists the
# documents: RFC 3279, 4055, 5758, 8410). `tests/test_asn1core_builders.py` holds each one byte for
# byte against what `cryptography`'s own builder writes.
_RSA_PKCS1 = {
    "sha1": (1, 2, 840, 113549, 1, 1, 5),
    "sha224": (1, 2, 840, 113549, 1, 1, 14),
    "sha256": (1, 2, 840, 113549, 1, 1, 11),
    "sha384": (1, 2, 840, 113549, 1, 1, 12),
    "sha512": (1, 2, 840, 113549, 1, 1, 13),
}
_ECDSA = {
    "sha1": (1, 2, 840, 10045, 4, 1),
    "sha224": (1, 2, 840, 10045, 4, 3, 1),
    "sha256": (1, 2, 840, 10045, 4, 3, 2),
    "sha384": (1, 2, 840, 10045, 4, 3, 3),
    "sha512": (1, 2, 840, 10045, 4, 3, 4),
}
_DSA = {
    "sha224": (2, 16, 840, 1, 101, 3, 4, 3, 1),
    "sha256": (2, 16, 840, 1, 101, 3, 4, 3, 2),
    "sha384": (2, 16, 840, 1, 101, 3, 4, 3, 3),
    "sha512": (2, 16, 840, 1, 101, 3, 4, 3, 4),
}
_ED25519 = (1, 3, 101, 112)
_ID_DSA = (1, 2, 840, 10040, 4, 1)
# namedCurve values for the curves the tests mint with; another curve's SPKI is taken from
# `cryptography`'s encoding (see `public_key_info`).
_CURVES = {
    "secp256r1": (1, 2, 840, 10045, 3, 1, 7),
    "secp384r1": (1, 3, 132, 0, 34),
    "secp521r1": (1, 3, 132, 0, 35),
}


@dataclass(frozen=True)
class Minted:
    der: bytes
    certificate: asn1core.Certificate
    key: PrivateKey


def name(text: str) -> bytes:
    """A Name of one commonName RDN, a UTF8String (what `cryptography` writes for a str value)."""
    return asn1core.build.name(
        asn1core.build.rdn(asn1core.build.attribute("CN", text, string="utf8", profile="der")),
        profile="der",
    )


def public_key_info(key: Any) -> bytes:
    """The SubjectPublicKeyInfo of a `cryptography` public or private key, built by asn1core."""
    if hasattr(key, "public_key"):
        key = key.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        numbers = key.public_numbers()
        return asn1core.build.rsa_public_key(numbers.n, numbers.e)
    if isinstance(key, ec.EllipticCurvePublicKey):
        curve = _CURVES.get(key.curve.name)
        if curve is None:
            return key.public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        point = key.public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        return asn1core.build.ec_public_key(curve, point)
    if isinstance(key, ed25519.Ed25519PublicKey):
        raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return asn1core.build.okp_public_key(_ED25519, raw)
    if isinstance(key, dsa.DSAPublicKey):
        # id-dsa with Dss-Parms { p, q, g }, the key itself a DSAPublicKey INTEGER (RFC 3279).
        dsa_numbers = key.public_numbers()
        group = dsa_numbers.parameter_numbers
        integer = asn1core.build.integer
        parameters = asn1core.build.sequence(integer(group.p), integer(group.q), integer(group.g))
        return asn1core.build.subject_public_key_info(
            asn1core.build.algorithm_identifier(_ID_DSA, parameters), integer(dsa_numbers.y)
        )
    raise TypeError(f"no SubjectPublicKeyInfo for {type(key).__name__}")


def _pss_salt(key: rsa.RSAPrivateKey, digest: hashes.HashAlgorithm, salt: Any) -> int:
    if isinstance(salt, int):
        return salt
    if salt is padding.PSS.DIGEST_LENGTH:
        return digest.digest_size
    if salt is padding.PSS.MAX_LENGTH:
        # emLen - hLen - 2 with emLen = ceil((modBits - 1) / 8), as `cryptography` computes it.
        return (key.key_size + 6) // 8 - digest.digest_size - 2
    raise ValueError(f"no fixed PSS salt length for {salt!r}")


def signature_algorithm(
    issuer_key: PrivateKey, hash_algorithm: Any = None, rsa_padding: Any = None
) -> bytes:
    """The AlgorithmIdentifier `issuer_key` signs under, built by `asn1core.build`."""
    if isinstance(issuer_key, ed25519.Ed25519PrivateKey):
        return asn1core.build.algorithm_identifier(_ED25519)
    digest = hash_algorithm or hashes.SHA256()
    if isinstance(issuer_key, rsa.RSAPrivateKey):
        if isinstance(rsa_padding, padding.PSS):
            # `cryptography` keeps the MGF1 hash and the salt length in private attributes.
            mgf = getattr(rsa_padding.mgf, "_algorithm", digest)
            salt = _pss_salt(issuer_key, digest, getattr(rsa_padding, "_salt_length", None))
            return asn1core.build.rsassa_pss(digest.name, salt_length=salt, mgf_hash=mgf.name)
        return asn1core.build.algorithm_identifier(_RSA_PKCS1[digest.name], asn1core.build.null())
    if isinstance(issuer_key, ec.EllipticCurvePrivateKey):
        return asn1core.build.algorithm_identifier(_ECDSA[digest.name])
    if isinstance(issuer_key, dsa.DSAPrivateKey):
        return asn1core.build.algorithm_identifier(_DSA[digest.name])
    raise TypeError(f"no signature algorithm for {type(issuer_key).__name__}")


def sign(
    issuer_key: PrivateKey, tbs: bytes, hash_algorithm: Any = None, rsa_padding: Any = None
) -> bytes:
    """The signature octets over `tbs`, made by `cryptography` (pkix only ever verifies)."""
    if isinstance(issuer_key, ed25519.Ed25519PrivateKey):
        return issuer_key.sign(tbs)
    digest = hash_algorithm or hashes.SHA256()
    if isinstance(issuer_key, rsa.RSAPrivateKey):
        return issuer_key.sign(tbs, rsa_padding or padding.PKCS1v15(), digest)
    if isinstance(issuer_key, ec.EllipticCurvePrivateKey):
        return issuer_key.sign(tbs, ec.ECDSA(digest))
    return issuer_key.sign(tbs, digest)


def _utc(moment: datetime.datetime) -> datetime.datetime:
    """A naive datetime is UTC, as `cryptography`'s builder read it; sub-seconds are dropped."""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.UTC)
    return moment.astimezone(datetime.UTC).replace(microsecond=0)


def build_certificate(
    subject_key: Any,
    issuer_key: PrivateKey,
    *,
    subject: str | bytes,
    issuer: str | bytes,
    serial: int,
    not_before: datetime.datetime,
    not_after: datetime.datetime,
    extensions: Sequence[ExtensionSpec] = (),
    hash_algorithm: Any = None,
    rsa_padding: Any = None,
) -> bytes:
    """A v3 certificate's DER: the TBSCertificate from `asn1core.build`, signed by `issuer_key`.

    `subject` and `issuer` are a common name or the DER of a Name. The "der" profile is used so a
    test may build what the RFC 5280 profile refuses (a CA certificate with no keyUsage or
    subjectKeyIdentifier, which is what `mint` has always produced).
    """
    algorithm = signature_algorithm(issuer_key, hash_algorithm, rsa_padding)
    tbs = asn1core.build.tbs_certificate(
        serial=serial,
        signature_algorithm=algorithm,
        issuer=issuer if isinstance(issuer, bytes) else name(issuer),
        not_before=_utc(not_before),
        not_after=_utc(not_after),
        subject=subject if isinstance(subject, bytes) else name(subject),
        subject_public_key_info=public_key_info(subject_key),
        extensions=extensions,
        version=3,
        profile="der",
    )
    signature = sign(issuer_key, tbs, hash_algorithm, rsa_padding)
    return asn1core.build.certificate(tbs, algorithm, signature)


def mint(
    subject_key: PrivateKey,
    issuer_key: PrivateKey,
    *,
    hash_algorithm: Any = None,
    rsa_padding: Any = None,
    subject: str = "subject",
    issuer: str = "issuer",
    not_before: datetime.datetime = NOT_BEFORE,
    not_after: datetime.datetime | None = None,
    serial: int | None = None,
) -> Minted:
    """A v3 certificate for `subject_key` signed by `issuer_key`: a critical basicConstraints with
    cA TRUE, ten years from `not_before` unless `not_after` is given, a random serial unless
    `serial` is."""
    der = build_certificate(
        subject_key,
        issuer_key,
        subject=subject,
        issuer=issuer,
        serial=x509.random_serial_number() if serial is None else serial,
        not_before=not_before,
        not_after=not_after or not_before + datetime.timedelta(days=3650),
        extensions=[asn1core.build.basic_constraints(True, critical=True)],
        hash_algorithm=hash_algorithm,
        rsa_padding=rsa_padding,
    )
    return Minted(der, asn1core.parse_certificate(der), subject_key)


def tlv(tag: int, content: bytes) -> bytes:
    """One element from its identifier octet (a low tag number, any class) and its content octets.

    The identifier is turned into an `asn1core.Tag` and encoded by `asn1core.build.tlv`, so the
    length is always the minimal definite form.
    """
    number = tag & 0x1F
    if number == 0x1F:
        raise ValueError("a high tag number is not a single identifier octet")
    return asn1core.build.tlv(
        asn1core.Tag(number, bool(tag & 0x20), asn1core.TagClass(tag >> 6)), content
    )


def parts(der: bytes) -> tuple[bytes, bytes]:
    """(tbsCertificate content octets, the signatureAlgorithm and signatureValue TLVs)."""
    document = asn1core.signed_document_parts(der)
    outer, _ = asn1core.decode(der, der=True)
    return document.tbs.content(), outer.content()[len(document.to_be_signed) :]


def join(tbs_content: bytes, rest: bytes) -> bytes:
    """Reassemble a certificate from edited parts, with every enclosing length recomputed."""
    return asn1core.build.sequence(asn1core.build.sequence(tbs_content), rest)


def replace_everywhere(der: bytes, old: bytes, new: bytes) -> bytes:
    """Edit the signature AlgorithmIdentifier in both places it appears, keeping the signature.

    The certificate is parsed and its TBSCertificate rebuilt field by field with
    `asn1core.build.tbs_certificate`: the names through `name_from_parsed`, the extensions through
    `extension_spec_from`, the validity Times and the SPKI as they were. `old` is replaced inside
    the TBS `signature` field and the outer `signatureAlgorithm`, and must occur in both. The
    signature value is carried over unchanged, so the result is a certificate whose signature no
    longer matches what it claims, which is what the callers test.
    """
    certificate = asn1core.parse_certificate(der)
    outer, _ = asn1core.decode(der, der=True)
    tbs_node, algorithm_node, _ = outer.children
    fields = [child for child in tbs_node.children if not child.tag.is_context(0)]
    if any(child.tag.is_context(1) or child.tag.is_context(2) for child in fields):
        raise ValueError("a certificate with unique identifiers is not rebuilt here")
    inner, outer_algorithm = fields[1].raw, algorithm_node.raw
    if old not in inner or old not in outer_algorithm:
        raise ValueError("the bytes to replace are not in both places")
    not_before, not_after = asn1core.decode(fields[3].raw, der=True)[0].children
    tbs = asn1core.build.tbs_certificate(
        serial=certificate.serial,
        signature_algorithm=inner.replace(old, new),
        issuer=asn1core.build.name_from_parsed(certificate.issuer),
        not_before=not_before.raw,
        not_after=not_after.raw,
        subject=asn1core.build.name_from_parsed(certificate.subject),
        subject_public_key_info=certificate.subject_public_key_info,
        extensions=[asn1core.build.extension_spec_from(e) for e in certificate.extensions],
        version=certificate.version
        + 1,  # the reader gives the INTEGER (2 is v3), the builder the version
        profile="der",
    )
    return asn1core.build.certificate(
        tbs, outer_algorithm.replace(old, new), certificate.signature_value
    )
