"""Ed448 signatures (RFC 8410 sections 3 and 6, RFC 8032 section 5.2) and compressed EC points.

Ed448 is verified by `sigwire.verify.eddsa.verify_ed448` (RFC 8032 section 5.2.7); pkix only reads
the identifiers and the key, through `asn1core.keys`. Two corpora: the Ed448 vectors of RFC 8032
section 7.4, wrapped in a SubjectPublicKeyInfo and fed through the same `check_signed_data` a
certificate goes through, and certificates minted here by `cryptography` (dev-only), so a pass
means another implementation's signature was accepted.

Compressed EC points (RFC 5480 section 2.2: the compressed form MAY be supported) are not: neither
`asn1core.keys` nor `sigwire.verify.ecdsa` decompresses a point, and decompression is curve
arithmetic, which pkix does not keep. The last test pins that refusal against a genuine signature,
so it reads as `SignatureUnsupported` and never as a verdict.
"""

from __future__ import annotations

import datetime
import random
from dataclasses import dataclass

import asn1core
import pytest
import sigwire.verify
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519
from cryptography.x509.oid import NameOID
from support import join, mint, parts, replace_everywhere, tlv

from pkix import _algorithms as alg
from pkix import errors
from pkix.validity import check_signature, check_signature_with_spki, check_signed_data

# RFC 8410 section 3: id-Ed448 OBJECT IDENTIFIER ::= { 1 3 101 113 }, parameters absent.
ED448_ALGORITHM = bytes.fromhex("300506032b6571")
ED448_WITH_NULL = bytes.fromhex("300706032b65710500")


def ed448_spki(public: bytes, algorithm: bytes = ED448_ALGORITHM) -> bytes:
    """SubjectPublicKeyInfo for a raw Ed448 key (RFC 8410 section 4: the key octets, no wrapping)."""
    return tlv(0x30, algorithm + tlv(0x03, b"\x00" + public))


# ---------------------------------------------------------------- RFC 8032 section 7.4


@dataclass(frozen=True)
class Vector:
    name: str
    public: bytes
    message: bytes
    signature: bytes


def _hex(*lines: str) -> bytes:
    return bytes.fromhex("".join(lines))


# Copied from RFC 8032 section 7.4 (read through the rfc_read tool, 2026-11-14): the "Blank",
# "1 octet", "11 octets", "12 octets", "13 octets" and "64 octets" Ed448 vectors.
VECTORS = [
    Vector(
        "blank",
        _hex(
            "5fd7449b59b461fd2ce787ec616ad46a",
            "1da1342485a70e1f8a0ea75d80e96778",
            "edf124769b46c7061bd6783df1e50f6c",
            "d1fa1abeafe8256180",
        ),
        b"",
        _hex(
            "533a37f6bbe457251f023c0d88f976ae",
            "2dfb504a843e34d2074fd823d41a591f",
            "2b233f034f628281f2fd7a22ddd47d78",
            "28c59bd0a21bfd3980ff0d2028d4b18a",
            "9df63e006c5d1c2d345b925d8dc00b41",
            "04852db99ac5c7cdda8530a113a0f4db",
            "b61149f05a7363268c71d95808ff2e65",
            "2600",
        ),
    ),
    Vector(
        "1 octet",
        _hex(
            "43ba28f430cdff456ae531545f7ecd0a",
            "c834a55d9358c0372bfa0c6c6798c086",
            "6aea01eb00742802b8438ea4cb82169c",
            "235160627b4c3a9480",
        ),
        _hex("03"),
        _hex(
            "26b8f91727bd62897af15e41eb43c377",
            "efb9c610d48f2335cb0bd0087810f435",
            "2541b143c4b981b7e18f62de8ccdf633",
            "fc1bf037ab7cd779805e0dbcc0aae1cb",
            "cee1afb2e027df36bc04dcecbf154336",
            "c19f0af7e0a6472905e799f1953d2a0f",
            "f3348ab21aa4adafd1d234441cf807c0",
            "3a00",
        ),
    ),
    Vector(
        "11 octets",
        _hex(
            "dcea9e78f35a1bf3499a831b10b86c90",
            "aac01cd84b67a0109b55a36e9328b1e3",
            "65fce161d71ce7131a543ea4cb5f7e9f",
            "1d8b00696447001400",
        ),
        _hex("0c3e544074ec63b0265e0c"),
        _hex(
            "1f0a8888ce25e8d458a21130879b840a",
            "9089d999aaba039eaf3e3afa090a09d3",
            "89dba82c4ff2ae8ac5cdfb7c55e94d5d",
            "961a29fe0109941e00b8dbdeea6d3b05",
            "1068df7254c0cdc129cbe62db2dc957d",
            "bb47b51fd3f213fb8698f064774250a5",
            "028961c9bf8ffd973fe5d5c206492b14",
            "0e00",
        ),
    ),
    Vector(
        "12 octets",
        _hex(
            "3ba16da0c6f2cc1f30187740756f5e79",
            "8d6bc5fc015d7c63cc9510ee3fd44adc",
            "24d8e968b6e46e6f94d19b945361726b",
            "d75e149ef09817f580",
        ),
        _hex("64a65f3cdedcdd66811e2915"),
        _hex(
            "7eeeab7c4e50fb799b418ee5e3197ff6",
            "bf15d43a14c34389b59dd1a7b1b85b4a",
            "e90438aca634bea45e3a2695f1270f07",
            "fdcdf7c62b8efeaf00b45c2c96ba457e",
            "b1a8bf075a3db28e5c24f6b923ed4ad7",
            "47c3c9e03c7079efb87cb110d3a99861",
            "e72003cbae6d6b8b827e4e6c143064ff",
            "3c00",
        ),
    ),
    Vector(
        "13 octets",
        _hex(
            "b3da079b0aa493a5772029f0467baebe",
            "e5a8112d9d3a22532361da294f7bb381",
            "5c5dc59e176b4d9f381ca0938e13c6c0",
            "7b174be65dfa578e80",
        ),
        _hex("64a65f3cdedcdd66811e2915e7"),
        _hex(
            "6a12066f55331b6c22acd5d5bfc5d712",
            "28fbda80ae8dec26bdd306743c5027cb",
            "4890810c162c027468675ecf645a8317",
            "6c0d7323a2ccde2d80efe5a1268e8aca",
            "1d6fbc194d3f77c44986eb4ab4177919",
            "ad8bec33eb47bbb5fc6e28196fd1caf5",
            "6b4e7e0ba5519234d047155ac727a105",
            "3100",
        ),
    ),
    Vector(
        "64 octets",
        _hex(
            "df9705f58edbab802c7f8363cfe5560a",
            "b1c6132c20a9f1dd163483a26f8ac53a",
            "39d6808bf4a1dfbd261b099bb03b3fb5",
            "0906cb28bd8a081f00",
        ),
        _hex(
            "bd0f6a3747cd561bdddf4640a332461a",
            "4a30a12a434cd0bf40d766d9c6d458e5",
            "512204a30c17d1f50b5079631f64eb31",
            "12182da3005835461113718d1a5ef944",
        ),
        _hex(
            "554bc2480860b49eab8532d2a533b7d5",
            "78ef473eeb58c98bb2d0e1ce488a98b1",
            "8dfde9b9b90775e67f47d4a1c3482058",
            "efc9f40d2ca033a0801b63d45b3b722e",
            "f552bad3b4ccb667da350192b61c508c",
            "f7b6b5adadc2c8d9a446ef003fb05cba",
            "5f30e88e36ec2703b349ca229c267083",
            "3900",
        ),
    ),
]

# RFC 8032 section 7.4 "1 octet (with context)": the "1 octet" key and message, context "foo".
CONTEXT_SIGNATURE = _hex(
    "d4f8f6131770dd46f40867d6fd5d5055",
    "de43541f8c5e35abbcd001b32a89f7d2",
    "151f7647f11d8ca2ae279fb842d60721",
    "7fce6e042f6815ea000c85741de5c8da",
    "1144a6a1aba7f96de42505d7a7298524",
    "fda538fccbbb754f578c1cad10d54d0d",
    "5428407e85dcbc98a49155c13764e66c",
    "3c00",
)


def _check(vector: Vector, *, message: bytes | None = None, signature: bytes | None = None):
    return check_signed_data(
        vector.message if message is None else message,
        ED448_ALGORITHM,
        ED448_ALGORITHM,
        vector.signature if signature is None else signature,
        ed448_spki(vector.public),
        what="RFC 8032 vector",
    )


@pytest.mark.parametrize("vector", VECTORS, ids=lambda v: v.name)
def test_rfc_8032_ed448_vectors_verify_through_pkix(vector: Vector) -> None:
    """RFC 8032 section 7.4, verified as RFC 8410 section 6 places them: id-Ed448, no parameters."""
    assert len(vector.public) == 57
    assert len(vector.signature) == 114
    result = _check(vector)
    assert (result.algorithm, result.scheme, result.hash_name, result.key) == (
        alg.ID_ED448,
        alg.ED448,
        None,
        "Ed448",
    )
    assert result.deprecated is False


@pytest.mark.parametrize("vector", VECTORS, ids=lambda v: v.name)
def test_a_changed_ed448_vector_is_an_invalid_signature(vector: Vector) -> None:
    rng = random.Random(8032)
    for _ in range(6):
        flipped = bytearray(vector.signature)
        flipped[rng.randrange(len(flipped))] ^= 1 << rng.randrange(8)
        with pytest.raises(errors.SignatureInvalid, match="ed448"):
            _check(vector, signature=bytes(flipped))
    with pytest.raises(errors.SignatureInvalid):
        _check(vector, message=vector.message + b"\x00")
    # A signature that is not 114 octets is False from sigwire, never an error (RFC 8032 erratum
    # 5930 is the reference code forgetting to raise on that path).
    for broken in (vector.signature[:-1], vector.signature + b"\x00"):
        with pytest.raises(errors.SignatureInvalid):
            _check(vector, signature=broken)


def test_a_context_signature_is_not_a_pure_ed448_signature() -> None:
    """RFC 8410 section 3 identifies EdDSA "in pure mode", so the context is the default empty
    string (RFC 8032 section 5.2), which "has to match octet by octet". The section 7.4 vector
    signed with context "foo" must therefore fail under id-Ed448."""
    one = next(v for v in VECTORS if v.name == "1 octet")
    assert _check(one).key == "Ed448"
    with pytest.raises(errors.SignatureInvalid):
        _check(one, signature=CONTEXT_SIGNATURE)


# ---------------------------------------------------------------- parameters and keys


def test_ed448_signature_parameters_must_be_absent() -> None:
    """RFC 8410 section 6: "When used to identify signature algorithms, the parameters MUST be
    absent" (verified erratum 7384 supplies the sa-Ed448 class, PARAMS ARE absent)."""
    scheme = alg.decode_signature_algorithm(ED448_ALGORITHM)
    assert (scheme.scheme, scheme.hash_name, scheme.algorithm.oid) == (
        alg.ED448,
        None,
        "1.3.101.113",
    )
    with pytest.raises(errors.MalformedAlgorithm, match="8410"):
        alg.decode_signature_algorithm(ED448_WITH_NULL)
    one = VECTORS[1]
    with pytest.raises(errors.MalformedAlgorithm, match="8410"):
        check_signed_data(
            one.message, ED448_WITH_NULL, ED448_WITH_NULL, one.signature, ed448_spki(one.public)
        )


def test_ed448_key_parameters_must_be_absent_and_the_key_57_octets() -> None:
    """RFC 8410 section 3, "For all of the OIDs, the parameters MUST be absent", enforced by
    `asn1core.keys.parse_spki`; the 57-octet length is RFC 8032 section 5.2.5's."""
    public = VECTORS[0].public
    assert alg.decode_public_key(ed448_spki(public)) == alg.Ed448Key(public)
    with pytest.raises(errors.MalformedAlgorithm, match="MUST be absent"):
        alg.decode_public_key(ed448_spki(public, ED448_WITH_NULL))
    for wrong in (public[:-1], public + b"\x00", public[:32]):
        with pytest.raises(errors.MalformedAlgorithm):
            alg.decode_public_key(ed448_spki(wrong))


def test_an_ed448_key_sigwire_refuses_is_not_a_verdict() -> None:
    """RFC 8032 section 5.2.3 step 1: a y-coordinate >= p fails decoding (`MalformedAlgorithm`).
    A small-order key is refused by sigwire's policy (`SignaturePolicyRefused`): RFC 8032 permits
    it, and neither is reported as a signature that does not verify."""
    one = VECTORS[1]
    p = 2**448 - 2**224 - 1
    not_canonical = p.to_bytes(57, "little")
    with pytest.raises(errors.MalformedAlgorithm, match="canonical"):
        check_signed_data(
            one.message, ED448_ALGORITHM, ED448_ALGORITHM, one.signature, ed448_spki(not_canonical)
        )
    neutral = (1).to_bytes(57, "little")  # (0, 1), the neutral point
    with pytest.raises(errors.SignaturePolicyRefused, match="small order"):
        check_signed_data(
            one.message, ED448_ALGORITHM, ED448_ALGORITHM, one.signature, ed448_spki(neutral)
        )


def test_a_policy_without_ed448_refuses_rather_than_fails() -> None:
    rules = {k: v for k, v in sigwire.verify.DEFAULT.rules.items() if k != "ed448"}
    no_ed448 = sigwire.verify.Policy("no-ed448", rules, "test")
    one = VECTORS[1]
    with pytest.raises(errors.SignaturePolicyRefused):
        check_signed_data(
            one.message,
            ED448_ALGORITHM,
            ED448_ALGORITHM,
            one.signature,
            ed448_spki(one.public),
            policy=no_ed448,
        )


# ---------------------------------------------------------------- minted certificates


def _name(text: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])


def _ed448_certificate(subject_key: object, issuer_key: ed448.Ed448PrivateKey) -> bytes:
    """A v3 CA certificate signed with Ed448 by `cryptography` (tests/support.mint signs Ed25519
    and the hash-based families only)."""
    start = datetime.datetime(2024, 1, 1)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name("ed448 subject"))
        .issuer_name(_name("ed448 issuer"))
        .public_key(subject_key.public_key())  # type: ignore[attr-defined]
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    )
    return builder.sign(issuer_key, None).public_bytes(serialization.Encoding.DER)


@pytest.fixture(scope="module")
def ed448_key() -> ed448.Ed448PrivateKey:
    return ed448.Ed448PrivateKey.generate()


@pytest.fixture(scope="module")
def ed448_root(ed448_key: ed448.Ed448PrivateKey) -> bytes:
    return _ed448_certificate(ed448_key, ed448_key)


def test_a_minted_ed448_certificate_verifies(
    ed448_key: ed448.Ed448PrivateKey, ed448_root: bytes
) -> None:
    parsed = asn1core.parse_certificate(ed448_root)
    assert parsed.signature_algorithm_raw == ED448_ALGORITHM
    result = check_signature(ed448_root, ed448_root)
    assert (result.algorithm, result.scheme, result.hash_name, result.key) == (
        "1.3.101.113",
        "ed448",
        None,
        "Ed448",
    )
    # The other implementation accepts the same bytes.
    ed448_key.public_key().verify(parsed.signature_value, parsed.tbs_certificate)
    # An Ed448 issuer signing a P-256 subject: the signature family is the issuer's.
    leaf = _ed448_certificate(ec.generate_private_key(ec.SECP256R1()), ed448_key)
    assert check_signature(leaf, ed448_root).key == "Ed448"


def test_a_flipped_ed448_certificate_signature_is_invalid(ed448_root: bytes) -> None:
    tbs_content, _ = parts(ed448_root)
    parsed = asn1core.parse_certificate(ed448_root)
    signature = bytearray(parsed.signature_value)
    signature[0] ^= 0x01
    forged = join(tbs_content, ED448_ALGORITHM + tlv(0x03, b"\x00" + bytes(signature)))
    with pytest.raises(errors.SignatureInvalid, match="ed448"):
        check_signature(forged, ed448_root)


def test_differential_ed448_against_cryptography(
    ed448_key: ed448.Ed448PrivateKey, ed448_root: bytes
) -> None:
    """Single-bit flips in a genuine Ed448 certificate: pkix and `cryptography` agree on each."""
    rng = random.Random(8410)
    original = asn1core.parse_certificate(ed448_root)
    top, _ = asn1core.decode(ed448_root, der=True)
    signature_start = len(ed448_root) - len(top.children[2].raw)
    positions = [rng.randrange(0, len(ed448_root)) for _ in range(16)]
    positions += [rng.randrange(signature_start + 3, len(ed448_root)) for _ in range(16)]
    compared = 0
    for position in positions:
        mutated = bytearray(ed448_root)
        mutated[position] ^= 1 << rng.randrange(8)
        try:
            parsed = asn1core.parse_certificate(bytes(mutated))
        except asn1core.Asn1Error:
            continue
        if parsed.signature_algorithm_raw != original.signature_algorithm_raw:
            continue
        try:
            check_signature(parsed, original)
        except errors.SignatureInvalid:
            pkix_accepts = False
        except errors.PkixError:
            continue
        else:
            pkix_accepts = True
        try:
            ed448_key.public_key().verify(parsed.signature_value, parsed.tbs_certificate)
        except InvalidSignature:
            oracle_accepts = False
        else:
            oracle_accepts = True
        assert pkix_accepts == oracle_accepts == False, f"byte {position}"  # noqa: E712
        compared += 1
    assert compared >= 20, f"only {compared} mutations reached verification"


def test_ed448_and_ed25519_do_not_cross(ed448_root: bytes) -> None:
    ed = ed25519.Ed25519PrivateKey.generate()
    ed25519_root = mint(ed, ed).der
    with pytest.raises(errors.SignatureInvalid, match="not Ed448"):
        check_signature(ed448_root, ed25519_root)
    with pytest.raises(errors.SignatureInvalid, match="not Ed25519"):
        check_signature(ed25519_root, ed448_root)


def test_an_ed448_certificate_with_parameters_is_malformed(
    ed448_key: ed448.Ed448PrivateKey, ed448_root: bytes
) -> None:
    """RFC 8410 section 6: id-Ed448 with NULL parameters in both signature algorithm fields. The
    subject is a P-256 key, so the two signature fields are the only places id-Ed448 appears."""
    leaf = _ed448_certificate(ec.generate_private_key(ec.SECP256R1()), ed448_key)
    forged = replace_everywhere(leaf, ED448_ALGORITHM, ED448_WITH_NULL)
    with pytest.raises(errors.MalformedAlgorithm, match="8410"):
        check_signature(forged, ed448_root)


# ---------------------------------------------------------------- RFC 5480 section 2.2


@pytest.mark.parametrize(
    ("curve", "curve_oid"),
    [
        (ec.SECP256R1(), "06082a8648ce3d030107"),
        (ec.SECP384R1(), "06052b81040022"),
        (ec.SECP521R1(), "06052b81040023"),
    ],
)
def test_a_compressed_ec_key_verifies_like_its_uncompressed_spelling(curve, curve_oid) -> None:
    """RFC 5480 section 2.2: implementations "MAY support the compressed form". pkix does since
    2026-11-14, through `sigwire.verify.ecdsa.decompress` (sigwire 78c3c10): a genuine signature
    checked under the compressed spelling of the issuer's key verifies, as under the uncompressed."""
    key = ec.generate_private_key(curve)
    certificate = mint(key, key, hash_algorithm=hashes.SHA256())
    compressed = key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )
    assert compressed[0] in (2, 3)
    algorithm = tlv(0x30, bytes.fromhex("06072a8648ce3d0201" + curve_oid))
    compressed_spki = tlv(0x30, algorithm + tlv(0x03, b"\x00" + compressed))
    assert check_signature_with_spki(
        certificate.der, certificate.certificate.subject_public_key_info
    )
    assert check_signature_with_spki(certificate.der, compressed_spki)


def test_a_compressed_point_off_the_curve_is_malformed_not_a_verdict() -> None:
    """An x with no square root, or not below p, names no point (SEC 1 section 2.3.4 step 2, as
    sigwire reads it): `MalformedAlgorithm`, never `SignatureInvalid`. The wrong parity of a real
    point is a different, valid key, so it is an invalid signature."""
    key = ec.generate_private_key(ec.SECP256R1())
    certificate = mint(key, key, hash_algorithm=hashes.SHA256())
    algorithm = tlv(0x30, bytes.fromhex("06072a8648ce3d020106082a8648ce3d030107"))

    def spki(point: bytes) -> bytes:
        return tlv(0x30, algorithm + tlv(0x03, b"\x00" + point))

    with pytest.raises(errors.MalformedAlgorithm):
        check_signature_with_spki(certificate.der, spki(b"\x02" + b"\xff" * 32))  # x >= p
    no_root = next(x for x in range(1, 100) if _no_point_on_p256(x))
    with pytest.raises(errors.MalformedAlgorithm):
        check_signature_with_spki(certificate.der, spki(b"\x02" + no_root.to_bytes(32, "big")))
    compressed = key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )
    flipped = bytes([compressed[0] ^ 1]) + compressed[1:]
    with pytest.raises(errors.SignatureInvalid):
        check_signature_with_spki(certificate.der, spki(flipped))


def _no_point_on_p256(x: int) -> bool:
    """True when x^3 - 3x + b is a non-residue mod p (Euler's criterion), so no y exists. The curve
    constants are P-256's, read from SP 800-186 section 3.2.1.3 (lines 764-798) on 2026-11-14."""
    p = 2**256 - 2**224 + 2**192 + 2**96 - 1
    b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
    w = (x**3 - 3 * x + b) % p
    return w != 0 and pow(w, (p - 1) // 2, p) == p - 1
