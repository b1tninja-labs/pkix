"""The test helpers build with `asn1core.build`, and what they build is what `cryptography` built.

ROADMAP row `tests.asn1core_build`. `support.mint()`, `support.replace_everywhere()` and the `mint()`
of `test_chain_candidates.py` used to call `cryptography`'s `CertificateBuilder`; they now build the
TBSCertificate with `asn1core.build` and only sign with `cryptography`. The old path is kept here as
the reference: with the serial fixed, every TBSCertificate field is deterministic, so the two TBS
encodings must be equal byte for byte, and so must the whole certificate wherever the signature
scheme is deterministic (RSA PKCS #1 v1.5 and Ed25519).
"""

from __future__ import annotations

import datetime
from typing import Any

import asn1core
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, padding, rsa
from cryptography.x509.oid import NameOID
from support import NOT_BEFORE, PrivateKey, join, mint, parts, replace_everywhere
from test_chain_candidates import mint as candidates_mint

SERIAL = 0x1D2C3B4A59687786950A1B2C3D4E5F6071829304

RSA = rsa.generate_private_key(65537, 2048)
DSA = dsa.generate_private_key(key_size=1024)  # noqa: S505 - matches tests/test_signatures.py
ED = ed25519.Ed25519PrivateKey.generate()
CURVES = {
    curve.name: ec.generate_private_key(curve)
    for curve in (ec.SECP256R1(), ec.SECP384R1(), ec.SECP521R1())
}


def _cn(text: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])


def old_mint(
    subject_key: PrivateKey,
    issuer_key: PrivateKey,
    *,
    hash_algorithm: Any = None,
    rsa_padding: Any = None,
    subject: str = "subject",
    issuer: str = "issuer",
    not_before: datetime.datetime = NOT_BEFORE,
    not_after: datetime.datetime | None = None,
    serial: int = SERIAL,
    extensions: list[tuple[x509.ExtensionType, bool]] | None = None,
) -> bytes:
    """`support.mint()` as it was at db18153: `cryptography`'s builder end to end."""
    builder = (
        x509.CertificateBuilder()
        .subject_name(_cn(subject))
        .issuer_name(_cn(issuer))
        .public_key(subject_key.public_key())
        .serial_number(serial)
        .not_valid_before(not_before)
        .not_valid_after(not_after or not_before + datetime.timedelta(days=3650))
    )
    for value, critical in extensions or [(x509.BasicConstraints(ca=True, path_length=None), True)]:
        builder = builder.add_extension(value, critical=critical)
    if isinstance(issuer_key, ed25519.Ed25519PrivateKey):
        issued = builder.sign(issuer_key, None)
    elif isinstance(issuer_key, rsa.RSAPrivateKey) and rsa_padding is not None:
        issued = builder.sign(
            issuer_key, hash_algorithm or hashes.SHA256(), rsa_padding=rsa_padding
        )
    else:
        issued = builder.sign(issuer_key, hash_algorithm or hashes.SHA256())
    return issued.public_bytes(serialization.Encoding.DER)


def _pss(digest: hashes.HashAlgorithm, salt: Any) -> Any:
    return padding.PSS(mgf=padding.MGF1(digest), salt_length=salt)


# (id, subject key, issuer key, keyword arguments, deterministic signature)
CASES: list[tuple[str, Any, Any, dict[str, Any], bool]] = [
    ("rsa-pkcs1-default", RSA, RSA, {}, True),
    *(
        (f"rsa-pkcs1-{h.name}", RSA, RSA, {"hash_algorithm": h}, True)
        for h in (hashes.SHA256(), hashes.SHA384(), hashes.SHA512())
    ),
    *(
        (
            f"rsa-pss-{h.name}-salt{s}",
            RSA,
            RSA,
            {"hash_algorithm": h, "rsa_padding": _pss(h, s)},
            False,
        )
        for h, s in ((hashes.SHA256(), 32), (hashes.SHA384(), 48), (hashes.SHA256(), 0))
    ),
    (
        "rsa-pss-digest-length",
        RSA,
        RSA,
        {
            "hash_algorithm": hashes.SHA256(),
            "rsa_padding": _pss(hashes.SHA256(), padding.PSS.DIGEST_LENGTH),
        },
        False,
    ),
    (
        "rsa-pss-max-length",
        RSA,
        RSA,
        {
            "hash_algorithm": hashes.SHA256(),
            "rsa_padding": _pss(hashes.SHA256(), padding.PSS.MAX_LENGTH),
        },
        False,
    ),
    *(
        (f"ecdsa-{c}-{h.name}", CURVES[c], CURVES[c], {"hash_algorithm": h}, False)
        for c, h in (
            ("secp256r1", hashes.SHA256()),
            ("secp256r1", hashes.SHA384()),
            ("secp384r1", hashes.SHA384()),
            ("secp521r1", hashes.SHA512()),
        )
    ),
    ("ed25519", ED, ED, {}, True),
    ("ed25519-signs-p256", CURVES["secp256r1"], ED, {}, True),
    ("p256-signs-rsa", RSA, CURVES["secp256r1"], {}, False),
    ("rsa-signs-ed25519", ED, RSA, {}, True),
    ("dsa", DSA, DSA, {}, False),
    (
        "dsa-leaf",
        DSA.parameters().generate_private_key(),
        DSA,
        {"subject": "leaf", "issuer": "root"},
        False,
    ),
    (
        "names",
        CURVES["secp256r1"],
        CURVES["secp256r1"],
        {"subject": "Example  Root", "issuer": "EXAMPLE ROOT"},
        False,
    ),
    (
        "validity-two-digit-years",
        CURVES["secp256r1"],
        CURVES["secp256r1"],
        {
            "not_before": datetime.datetime(1950, 1, 1),
            "not_after": datetime.datetime(2049, 12, 31, 23, 59, 59),
        },
        False,
    ),
    (
        "validity-no-expiration",
        CURVES["secp256r1"],
        CURVES["secp256r1"],
        {"not_after": datetime.datetime(9999, 12, 31, 23, 59, 59)},
        False,
    ),
    (
        "validity-aware",
        CURVES["secp256r1"],
        CURVES["secp256r1"],
        {
            "not_before": datetime.datetime(
                2024, 1, 1, 5, tzinfo=datetime.timezone(datetime.timedelta(hours=5))
            )
        },
        False,
    ),
]


def _signature_check(issuer_key: Any, der: bytes, kwargs: dict[str, Any]) -> None:
    """Verify the new certificate's signature with `cryptography`, as the old one would have been."""
    certificate = asn1core.parse_certificate(der)
    tbs, signature = certificate.tbs_certificate, certificate.signature_value
    public = issuer_key.public_key()
    digest = kwargs.get("hash_algorithm") or hashes.SHA256()
    if isinstance(public, ed25519.Ed25519PublicKey):
        public.verify(signature, tbs)
    elif isinstance(public, rsa.RSAPublicKey):
        public.verify(signature, tbs, kwargs.get("rsa_padding") or padding.PKCS1v15(), digest)
    elif isinstance(public, ec.EllipticCurvePublicKey):
        public.verify(signature, tbs, ec.ECDSA(digest))
    else:
        public.verify(signature, tbs, digest)


@pytest.mark.parametrize(
    ("subject_key", "issuer_key", "kwargs", "deterministic"),
    [case[1:] for case in CASES],
    ids=[case[0] for case in CASES],
)
def test_mint_writes_the_tbs_cryptographys_builder_wrote(
    subject_key: Any, issuer_key: Any, kwargs: dict[str, Any], deterministic: bool
) -> None:
    new = mint(subject_key, issuer_key, serial=SERIAL, **kwargs).der
    old = old_mint(subject_key, issuer_key, **kwargs)
    new_tbs, new_rest = parts(new)
    old_tbs, old_rest = parts(old)
    assert new_tbs == old_tbs
    new_algorithm = asn1core.parse_certificate(new).signature_algorithm_raw
    assert new_algorithm == asn1core.parse_certificate(old).signature_algorithm_raw
    assert new_rest.startswith(new_algorithm)
    assert old_rest.startswith(new_algorithm)
    if deterministic:
        assert new == old
    _signature_check(issuer_key, new, kwargs)
    x509.load_der_x509_certificate(new)  # and cryptography reads it back


def test_mint_keeps_a_random_serial_by_default() -> None:
    key = CURVES["secp256r1"]
    first, second = mint(key, key), mint(key, key)
    assert first.certificate.serial != second.certificate.serial
    assert 0 < first.certificate.serial < 1 << 159


def _key_id(key: Any) -> x509.SubjectKeyIdentifier:
    return x509.SubjectKeyIdentifier.from_public_key(key.public_key())


@pytest.mark.parametrize(("ca", "path_length"), [(True, None), (True, 0), (False, None)])
@pytest.mark.parametrize("key_identifiers", [False, True])
def test_chain_candidates_mint_matches_cryptographys_builder(
    ca: bool, path_length: int | None, key_identifiers: bool
) -> None:
    key, issuer_key = CURVES["secp256r1"], ec.generate_private_key(ec.SECP256R1())
    new = candidates_mint(
        "Cross CA", "Test Root", ca=ca, serial=42, key=key, issuer_key=issuer_key,
        path_length=path_length, key_identifiers=key_identifiers,
    )  # fmt: skip
    extensions: list[tuple[x509.ExtensionType, bool]] = [
        (x509.BasicConstraints(ca=ca, path_length=path_length), True)
    ]
    if key_identifiers:
        extensions += [
            (_key_id(key), False),
            (x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False),
        ]
    old = old_mint(
        key, issuer_key, subject="Cross CA", issuer="Test Root", serial=42, extensions=extensions
    )
    assert parts(new.raw)[0] == parts(old)[0]
    _signature_check(issuer_key, new.raw, {})


@pytest.mark.parametrize(
    "case", ["ecdsa-secp256r1-sha256", "rsa-pkcs1-sha256", "dsa", "p256-signs-rsa"]
)
def test_replace_everywhere_matches_the_byte_replacement_it_replaced(case: str) -> None:
    _, subject_key, issuer_key, kwargs, _ = next(c for c in CASES if c[0] == case)
    der = mint(subject_key, issuer_key, **kwargs).der
    algorithm = asn1core.parse_certificate(der).signature_algorithm_raw
    unknown = bytes.fromhex("300a06082a0304050607080a")  # 1.2.3.4.5.6.7.8.10
    tbs_content, rest = parts(der)
    expected = join(tbs_content.replace(algorithm, unknown), rest.replace(algorithm, unknown))
    edited = replace_everywhere(der, algorithm, unknown)
    assert edited == expected
    parsed = asn1core.parse_certificate(edited)
    assert parsed.signature_algorithm == (1, 2, 3, 4, 5, 6, 7, 8, 10)
    assert parsed.signature_value == asn1core.parse_certificate(der).signature_value


def test_replace_everywhere_edits_only_the_signature_fields() -> None:
    """Where the signature AlgorithmIdentifier also names the key (Ed25519 signing an Ed25519 key),
    the old byte replacement rewrote the SPKI as well. The structural rebuild touches the two
    signature fields and leaves the key alone; no caller relied on the old reach (the Ed448 test
    says so of its own certificate)."""
    der = mint(ED, ED).der
    algorithm = asn1core.parse_certificate(der).signature_algorithm_raw
    unknown = bytes.fromhex("300a06082a0304050607080a")
    edited = asn1core.parse_certificate(replace_everywhere(der, algorithm, unknown))
    assert edited.subject_public_key_info == asn1core.parse_certificate(der).subject_public_key_info
    assert edited.signature_algorithm == (1, 2, 3, 4, 5, 6, 7, 8, 10)


def test_replace_everywhere_refuses_bytes_outside_the_algorithm_fields() -> None:
    key = CURVES["secp256r1"]
    der = mint(key, key).der
    with pytest.raises(ValueError, match="both places"):
        replace_everywhere(der, b"subject", b"Subject")


def test_mint_does_not_use_cryptographys_certificate_builder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on db18153, where `support.mint()` called `x509.CertificateBuilder.sign`."""

    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("x509.CertificateBuilder.sign was called")

    monkeypatch.setattr(x509.CertificateBuilder, "sign", refuse)
    for _, subject_key, issuer_key, kwargs, _ in CASES:
        minted = mint(subject_key, issuer_key, **kwargs)
        assert minted.certificate.version == 2  # v3 on the wire
    key = CURVES["secp256r1"]
    der = mint(key, key).der
    algorithm = asn1core.parse_certificate(der).signature_algorithm_raw
    replace_everywhere(der, algorithm, bytes.fromhex("300a06082a0304050607080a"))
