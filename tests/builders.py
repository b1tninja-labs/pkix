"""Certificates with chosen extensions, built with `asn1core.build` and signed with `cryptography`.

`cryptography` (a dev dependency, never imported by pkix) is only the signer and the encoder of each
extension value; the structure is `asn1core.build`'s. One P-256 key signs everything, which keeps the
suite fast, and every signature is genuine, so the path walk's signature step passes.
"""

from __future__ import annotations

import datetime
from collections.abc import Sequence

import asn1core
import asn1core.build
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID

ECDSA_SHA256 = "1.2.840.10045.4.3.2"  # RFC 5758 sec. 3.2, ecdsa-with-SHA256
KEY = ec.generate_private_key(ec.SECP256R1())
NOT_BEFORE = datetime.datetime(2024, 1, 1, tzinfo=datetime.UTC)

type Extension = tuple[x509.ExtensionType, bool]


def dn(*parts: str, email: str | None = None) -> x509.Name:
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, p) for p in parts]
    if email is not None:
        attrs.append(x509.NameAttribute(NameOID.EMAIL_ADDRESS, email))
    return x509.Name(attrs)


def certificate(
    subject: x509.Name,
    issuer: x509.Name,
    extensions: Sequence[Extension] = (),
) -> asn1core.Certificate:
    """A version 3 certificate built with `asn1core.build`, signed by `KEY`.

    `cryptography` supplies only the signature, the SPKI encoding and the DER of each extension value
    (`public_bytes()`); the structure around them is `asn1core.build`'s. The "der" profile is used
    because these tests build the out-of-profile shapes (an empty subject, a critical extension that
    nothing processes) that the RFC 5280 profile would refuse.
    """
    algorithm = asn1core.build.algorithm_identifier(ECDSA_SHA256)
    tbs = asn1core.build.tbs_certificate(
        serial=x509.random_serial_number(),
        signature_algorithm=algorithm,
        issuer=issuer.public_bytes(),
        not_before=NOT_BEFORE,
        not_after=NOT_BEFORE + datetime.timedelta(days=3650),
        subject=subject.public_bytes(),
        subject_public_key_info=KEY.public_key().public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo
        ),
        extensions=[
            asn1core.build.extension(
                value.oid.dotted_string, value.public_bytes(), critical=critical
            )
            for value, critical in extensions
        ],
        version=3,
        profile="der",
    )
    signature = KEY.sign(tbs, ec.ECDSA(hashes.SHA256()))
    return asn1core.parse_certificate(asn1core.build.certificate(tbs, algorithm, signature))


def oid(dotted: str) -> x509.ObjectIdentifier:
    return x509.ObjectIdentifier(dotted)
