"""id-RSASSA-PSS public keys (RFC 4055 sections 1.2, 3.1, 3.3; RFC 5756) and ML-DSA (RFC 9881).

RSASSA-PSS: every signature below is made by `cryptography` (dev-only) over the bytes pkix checks,
so a refusal can only come from the key's restriction and never from a bad signature. The rules are
RFC 4055 section 1.2 (an id-RSASSA-PSS key is for RSASSA-PSS only) and section 3.3 (with parameters
in the key, the signature's must match them except saltLength, which must be at least the key's).

ML-DSA: the oracle is the self-signed ML-DSA-44 certificate of RFC 9881 Appendix C.3, copied below
(read through the rfc_read tool, 2026-11-14). The arithmetic is `sigwire.verify.mldsa`, which needs
`cryptography` 48.0.0 or newer as its backend; on an older one the certificate is
`SignatureUnsupported` and the arithmetic test is skipped. ML-DSA-65 and ML-DSA-87 are
`SignatureUnsupported` everywhere: sigwire[verify] offers ML-DSA-44 only.
"""

from __future__ import annotations

import base64

import asn1core
import pytest
import sigwire.verify
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from support import join, mint, parts, tlv

from pkix import _algorithms as alg
from pkix import errors
from pkix.validity import check_signature, check_signature_with_spki, check_signed_data

# ---------------------------------------------------------------- RSASSA-PSS keys

PSS_OID = bytes.fromhex("06092a864886f70d01010a")  # RFC 4055 section 3.1, { pkcs-1 10 }
MGF1_OID = bytes.fromhex("06092a864886f70d010108")
SHA1_ID = bytes.fromhex("300906052b0e03021a0500")
SHA256_ID = bytes.fromhex("300d06096086480165030402010500")
SHA384_ID = bytes.fromhex("300d06096086480165030402020500")
SHA256_WITH_RSA = bytes.fromhex("300d06092a864886f70d01010b0500")
MESSAGE = b"the tbsCertificate stands in here"


def _explicit(number: int, inner: bytes) -> bytes:
    return tlv(0xA0 + number, inner)


def pss_params(
    hash_id: bytes | None = None,
    mgf_hash_id: bytes | None = None,
    salt: int | None = None,
    trailer: int | None = None,
) -> bytes:
    """RSASSA-PSS-params (RFC 4055 section 3.1), each field present only when given."""
    fields = b""
    if hash_id is not None:
        fields += _explicit(0, hash_id)
    if mgf_hash_id is not None:
        fields += _explicit(1, tlv(0x30, MGF1_OID + mgf_hash_id))
    if salt is not None:
        fields += _explicit(2, tlv(0x02, bytes([salt])))
    if trailer is not None:
        fields += _explicit(3, tlv(0x02, bytes([trailer])))
    return tlv(0x30, fields)


def pss_algorithm(parameters: bytes | None) -> bytes:
    return tlv(0x30, PSS_OID + (parameters or b""))


def pss_spki(key: rsa.RSAPrivateKey, parameters: bytes | None = None) -> bytes:
    """An id-RSASSA-PSS SubjectPublicKeyInfo; the key is the RSAPublicKey of RFC 4055 section 1.2."""
    public = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.PKCS1
    )
    return tlv(0x30, pss_algorithm(parameters) + tlv(0x03, b"\x00" + public))


def rsa_spki(key: rsa.RSAPrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


_HASHES: dict[str, hashes.HashAlgorithm] = {
    "sha1": hashes.SHA1(),  # noqa: S303 - the RFC 4055 section 3.1 default
    "sha256": hashes.SHA256(),
    "sha384": hashes.SHA384(),
}
_IDS = {"sha1": SHA1_ID, "sha256": SHA256_ID, "sha384": SHA384_ID}


def pss_signed(
    key: rsa.RSAPrivateKey, hash_name: str, mgf_hash: str, salt: int
) -> tuple[bytes, bytes]:
    """(signatureAlgorithm, signature) for a genuine RSASSA-PSS signature over MESSAGE."""
    signature = key.sign(
        MESSAGE,
        padding.PSS(mgf=padding.MGF1(_HASHES[mgf_hash]), salt_length=salt),
        _HASHES[hash_name],
    )
    algorithm = pss_algorithm(pss_params(_IDS[hash_name], _IDS[mgf_hash], salt))
    return algorithm, signature


def verify(
    algorithm: bytes,
    signature: bytes,
    spki: bytes,
    policy: sigwire.verify.Policy = sigwire.verify.DEFAULT,
) -> str:
    return check_signed_data(MESSAGE, algorithm, algorithm, signature, spki, policy=policy).key


@pytest.fixture(scope="module")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(65537, 2048)


def test_an_id_rsassa_pss_key_without_parameters_verifies_pss(rsa_key: rsa.RSAPrivateKey) -> None:
    """RFC 4055 section 3.3 case 2: parameters absent from the key, no parameter validation."""
    assert alg.decode_public_key(pss_spki(rsa_key)) == alg.RsaPssKey(
        rsa_key.public_key().public_numbers().n, 65537, None
    )
    for hash_name, salt in (("sha256", 32), ("sha384", 0), ("sha256", 64)):
        algorithm, signature = pss_signed(rsa_key, hash_name, hash_name, salt)
        assert verify(algorithm, signature, pss_spki(rsa_key)) == "RSA-2048"
    # The same genuine signature with one bit flipped is a verdict, not a refusal.
    algorithm, signature = pss_signed(rsa_key, "sha256", "sha256", 32)
    flipped = bytes([signature[0] ^ 1]) + signature[1:]
    with pytest.raises(errors.SignatureInvalid, match="does not verify"):
        verify(algorithm, flipped, pss_spki(rsa_key))


def test_an_id_rsassa_pss_key_refuses_a_pkcs1v15_signature(rsa_key: rsa.RSAPrivateKey) -> None:
    """RFC 4055 section 1.2: the certificate user "MUST only use the certified RSA public key for
    RSASSA-PSS operations". The control is the same signature under rsaEncryption, which verifies."""
    signature = rsa_key.sign(MESSAGE, padding.PKCS1v15(), hashes.SHA256())
    assert verify(SHA256_WITH_RSA, signature, rsa_spki(rsa_key)) == "RSA-2048"
    for parameters in (None, pss_params(SHA256_ID, SHA256_ID, 32)):
        with pytest.raises(errors.SignatureInvalid, match=r"RFC 4055 section 1\.2"):
            verify(SHA256_WITH_RSA, signature, pss_spki(rsa_key, parameters))


def test_key_parameters_restrict_the_signature_parameters(rsa_key: rsa.RSAPrivateKey) -> None:
    """RFC 4055 section 3.3 case 3: hash and mask generation function MUST match the key's, and
    saltLength MUST be greater than or equal to the key's. Every signature here is genuine."""
    spki = pss_spki(rsa_key, pss_params(SHA256_ID, SHA256_ID, 32))
    assert alg.decode_public_key(spki) == alg.RsaPssKey(
        rsa_key.public_key().public_numbers().n, 65537, alg.PssParameters("sha256", "sha256", 32)
    )
    assert verify(*pss_signed(rsa_key, "sha256", "sha256", 32), spki) == "RSA-2048"
    assert verify(*pss_signed(rsa_key, "sha256", "sha256", 64), spki) == "RSA-2048"  # greater
    with pytest.raises(errors.SignatureInvalid, match="saltLength 31 is below the key's 32"):
        verify(*pss_signed(rsa_key, "sha256", "sha256", 31), spki)
    with pytest.raises(errors.SignatureInvalid, match="hash sha384 differs"):
        verify(*pss_signed(rsa_key, "sha384", "sha384", 48), spki)
    with pytest.raises(errors.SignatureInvalid, match="MGF1 hash sha384 differs"):
        verify(*pss_signed(rsa_key, "sha256", "sha384", 32), spki)
    # The same signatures under a key without parameters (case 2) all verify: the refusals above
    # are the restriction's and nothing else.
    for signed in (
        pss_signed(rsa_key, "sha256", "sha256", 31),
        pss_signed(rsa_key, "sha384", "sha384", 48),
        pss_signed(rsa_key, "sha256", "sha384", 32),
    ):
        assert verify(*signed, pss_spki(rsa_key)) == "RSA-2048"


def test_an_absent_field_matches_its_explicit_default(rsa_key: rsa.RSAPrivateKey) -> None:
    """RFC 4055 section 3.1: validators MUST treat an absent hashAlgorithm, maskGenAlgorithm and
    trailerField as the explicit default, so an all-defaults key matches a signature that spells
    sha1, mgf1SHA1 and trailerField 1 out. SHA-1 needs the legacy policy."""
    spki = pss_spki(rsa_key, pss_params())
    assert alg.decode_public_key(spki) == alg.RsaPssKey(
        rsa_key.public_key().public_numbers().n, 65537, alg.PssParameters("sha1", "sha1", 20)
    )
    signature = rsa_key.sign(
        MESSAGE, padding.PSS(mgf=padding.MGF1(_HASHES["sha1"]), salt_length=20), _HASHES["sha1"]
    )
    explicit = pss_algorithm(pss_params(SHA1_ID, SHA1_ID, 20, 1))
    assert verify(explicit, signature, spki, sigwire.verify.LEGACY) == "RSA-2048"
    with pytest.raises(errors.SignaturePolicyRefused):
        verify(explicit, signature, spki)


def test_pss_key_parameters_must_be_rsassa_pss_params(rsa_key: rsa.RSAPrivateKey) -> None:
    """RFC 4055 section 3.1: present parameters "MUST employ the RSASSA-PSS-params syntax", and
    trailerField "MUST be 1"."""
    with pytest.raises(errors.MalformedAlgorithm, match="not a SEQUENCE"):
        alg.decode_public_key(pss_spki(rsa_key, bytes.fromhex("0500")))
    with pytest.raises(errors.MalformedAlgorithm, match="trailerField"):
        alg.decode_public_key(pss_spki(rsa_key, pss_params(trailer=2)))
    with pytest.raises(errors.MalformedAlgorithm, match="id-mgf1"):
        alg.decode_public_key(pss_spki(rsa_key, tlv(0x30, _explicit(1, SHA256_ID))))


def test_a_certificate_signed_under_an_id_rsassa_pss_key(rsa_key: rsa.RSAPrivateKey) -> None:
    """The certificate path: a PSS-signed certificate verifies under the issuer's id-RSASSA-PSS key
    with matching parameters, and a PKCS #1 v1.5 certificate from the same key is refused."""
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
    leaf = mint(rsa_key, rsa_key, hash_algorithm=hashes.SHA256(), rsa_padding=pss)
    restricted = pss_spki(rsa_key, pss_params(SHA256_ID, SHA256_ID, 32))
    result = check_signature_with_spki(leaf.der, restricted)
    assert (result.scheme, result.hash_name, result.key) == ("rsa-pss", "sha256", "RSA-2048")
    tighter = pss_spki(rsa_key, pss_params(SHA256_ID, SHA256_ID, 48))
    with pytest.raises(errors.SignatureInvalid, match="saltLength"):
        check_signature_with_spki(leaf.der, tighter)
    plain = mint(rsa_key, rsa_key)
    with pytest.raises(errors.SignatureInvalid, match=r"RFC 4055 section 1\.2"):
        check_signature_with_spki(plain.der, restricted)


# ---------------------------------------------------------------- ML-DSA (RFC 9881)

# RFC 9881 Appendix C.3: "a self-signed certificate for the ML-DSA-44 public key" (2026-11-14).
ML_DSA_44_CERTIFICATE = base64.b64decode(
    "".join(
        line.strip()
        for line in """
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
AAAAABcmOEM=
""".splitlines()
    )
)

# RFC 9881 section 2: id-ml-dsa-44, -65 and -87, parameters absent.
ML_DSA_44_ALGORITHM = bytes.fromhex("300b0609608648016503040311")
ML_DSA_65_ALGORITHM = bytes.fromhex("300b0609608648016503040312")
ML_DSA_87_ALGORITHM = bytes.fromhex("300b0609608648016503040313")


def _backend_has_ml_dsa() -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric import (  # type: ignore[attr-defined, unused-ignore]  # noqa: F401
            mldsa,
        )
    except ImportError:
        return False
    return True


HAS_ML_DSA = _backend_has_ml_dsa()


def ml_dsa_spki(public: bytes, algorithm: bytes = ML_DSA_44_ALGORITHM) -> bytes:
    """RFC 9881 section 4: the BIT STRING holds the raw public key, "no ASN.1 wrapping"."""
    return tlv(0x30, algorithm + tlv(0x03, b"\x00" + public))


def test_the_rfc_9881_certificate_reads_as_ml_dsa_44() -> None:
    """The example certificate's key is a 1312-octet ML-DSA-44 key and its signature 2420 octets
    (FIPS 204 Table 2); both algorithm fields are id-ml-dsa-44 with parameters absent."""
    certificate = asn1core.parse_certificate(ML_DSA_44_CERTIFICATE)
    key = alg.decode_public_key(certificate.subject_public_key_info)
    assert isinstance(key, alg.MlDsaKey)
    assert (key.parameter_set, len(key.public)) == ("ML-DSA-44", 1312)
    assert certificate.signature_algorithm_raw == ML_DSA_44_ALGORITHM
    assert len(certificate.signature_value) == 2420
    scheme = alg.decode_signature_algorithm(certificate.signature_algorithm_raw)
    assert (scheme.scheme, scheme.hash_name) == (alg.ML_DSA_44, None)


@pytest.mark.skipif(not HAS_ML_DSA, reason="sigwire.verify.mldsa needs cryptography >= 48.0.0")
def test_rfc_9881_ml_dsa_44_certificate_verifies() -> None:
    """RFC 9881 Appendix C.3, verified as RFC 5280 section 6.1.3(a)(1) would: pure ML-DSA-44 over
    the DER tbsCertificate with the empty context (RFC 9881 section 3)."""
    result = check_signature(ML_DSA_44_CERTIFICATE, ML_DSA_44_CERTIFICATE)
    assert (result.algorithm, result.scheme, result.hash_name, result.key) == (
        "2.16.840.1.101.3.4.3.17",
        "ml-dsa-44",
        None,
        "ML-DSA-44",
    )
    assert not result.deprecated


@pytest.mark.skipif(not HAS_ML_DSA, reason="sigwire.verify.mldsa needs cryptography >= 48.0.0")
def test_a_tampered_ml_dsa_44_certificate_is_invalid() -> None:
    tbs_content, rest = parts(ML_DSA_44_CERTIFICATE)
    serial_at = tbs_content.index(bytes.fromhex("159ffe6f"))
    edited = tbs_content[:serial_at] + b"\x16" + tbs_content[serial_at + 1 :]
    tampered = join(edited, rest)
    with pytest.raises(errors.SignatureInvalid, match="does not verify"):
        check_signature(tampered, ML_DSA_44_CERTIFICATE)
    # A flipped bit in the signature, too.
    certificate = asn1core.parse_certificate(ML_DSA_44_CERTIFICATE)
    signature = bytearray(certificate.signature_value)
    signature[100] ^= 0x01
    with pytest.raises(errors.SignatureInvalid, match="does not verify"):
        check_signed_data(
            certificate.tbs_certificate,
            ML_DSA_44_ALGORITHM,
            ML_DSA_44_ALGORITHM,
            bytes(signature),
            certificate.subject_public_key_info,
        )


@pytest.mark.skipif(HAS_ML_DSA, reason="the backend has ML-DSA; the arithmetic test runs instead")
def test_without_an_ml_dsa_backend_the_certificate_is_unsupported_not_a_verdict() -> None:
    with pytest.raises(errors.SignatureUnsupported, match=r"48\.0\.0"):
        check_signature(ML_DSA_44_CERTIFICATE, ML_DSA_44_CERTIFICATE)


def test_an_ml_dsa_44_signature_of_the_wrong_length_is_invalid() -> None:
    """FIPS 204 Table 2: an ML-DSA-44 signature is 2420 octets; sigwire answers False for any
    other length before the backend is reached, so this runs on every backend."""
    certificate = asn1core.parse_certificate(ML_DSA_44_CERTIFICATE)
    for signature in (certificate.signature_value[:-1], certificate.signature_value + b"\x00"):
        with pytest.raises(errors.SignatureInvalid, match="does not verify"):
            check_signed_data(
                certificate.tbs_certificate,
                ML_DSA_44_ALGORITHM,
                ML_DSA_44_ALGORITHM,
                signature,
                certificate.subject_public_key_info,
            )


def test_ml_dsa_signature_parameters_must_be_absent() -> None:
    """RFC 9881 section 3: "The parameters of these signature algorithms MUST be absent"."""
    for algorithm in (ML_DSA_44_ALGORITHM, ML_DSA_65_ALGORITHM, ML_DSA_87_ALGORITHM):
        with_null = tlv(0x30, algorithm[2:] + b"\x05\x00")
        with pytest.raises(errors.MalformedAlgorithm, match="MUST be absent"):
            alg.decode_signature_algorithm(with_null)
    with_null = tlv(0x30, ML_DSA_44_ALGORITHM[2:] + b"\x05\x00")
    # Only the two signature fields: the first occurrence inside the tbsCertificate is its
    # signature field, and the subjectPublicKeyInfo's (whose length is not recomputed) stays.
    tbs_content, rest = parts(ML_DSA_44_CERTIFICATE)
    forged = join(
        tbs_content.replace(ML_DSA_44_ALGORITHM, with_null, 1),
        rest.replace(ML_DSA_44_ALGORITHM, with_null, 1),
    )
    with pytest.raises(errors.MalformedAlgorithm, match="MUST be absent"):
        check_signature(forged, ML_DSA_44_CERTIFICATE)


def test_ml_dsa_key_parameters_absent_and_size_fixed() -> None:
    """RFC 9881 section 2 (parameters MUST be absent) and section 4 (ML-DSA-44-PublicKey SIZE
    (1312), -65 SIZE (1952), -87 SIZE (2592), the last as corrected by erratum 8699)."""
    public = bytes(range(256)) * 5 + bytes(32)
    assert alg.decode_public_key(ml_dsa_spki(public)) == alg.MlDsaKey("ML-DSA-44", public)
    with pytest.raises(errors.MalformedAlgorithm, match="MUST be absent"):
        alg.decode_public_key(ml_dsa_spki(public, tlv(0x30, ML_DSA_44_ALGORITHM[2:] + b"\x05\x00")))
    for wrong in (public[:-1], public + b"\x00"):
        with pytest.raises(errors.MalformedAlgorithm, match="1312"):
            alg.decode_public_key(ml_dsa_spki(wrong))
    with pytest.raises(errors.MalformedAlgorithm, match="1952"):
        alg.decode_public_key(ml_dsa_spki(public, ML_DSA_65_ALGORITHM))
    with pytest.raises(errors.MalformedAlgorithm, match="2592"):
        alg.decode_public_key(ml_dsa_spki(bytes(2602), ML_DSA_87_ALGORITHM))  # erratum 8699


def test_ml_dsa_65_and_87_are_unsupported_not_verdicts() -> None:
    """sigwire[verify] offers pure ML-DSA-44 only, so the other two parameter sets are refused as
    unsupported, for the signature algorithm and for the key alike."""
    for algorithm, size in ((ML_DSA_65_ALGORITHM, 1952), (ML_DSA_87_ALGORITHM, 2592)):
        with pytest.raises(errors.SignatureUnsupported, match="ML-DSA-44 only"):
            alg.decode_signature_algorithm(algorithm)
        with pytest.raises(errors.SignatureUnsupported, match="ML-DSA-44 only"):
            alg.decode_public_key(ml_dsa_spki(bytes(size), algorithm))
    # The RFC certificate relabelled as ML-DSA-65: refused before any arithmetic.
    relabelled = ML_DSA_44_CERTIFICATE.replace(
        bytes.fromhex("0609608648016503040311"), bytes.fromhex("0609608648016503040312")
    )
    with pytest.raises(errors.SignatureUnsupported, match="ML-DSA-65"):
        check_signature(relabelled, ML_DSA_44_CERTIFICATE)


def test_ml_dsa_and_other_families_do_not_cross(rsa_key: rsa.RSAPrivateKey) -> None:
    """An ML-DSA-44 signature under an RSA key, and an RSA signature under an ML-DSA-44 key, are
    not verifiable: the key of another family is `SignatureInvalid`, as for every other pair."""
    certificate = asn1core.parse_certificate(ML_DSA_44_CERTIFICATE)
    with pytest.raises(errors.SignatureInvalid, match="not ML-DSA-44"):
        check_signature_with_spki(ML_DSA_44_CERTIFICATE, rsa_spki(rsa_key))
    plain = mint(rsa_key, rsa_key)
    with pytest.raises(errors.SignatureInvalid, match="not RSA"):
        check_signature_with_spki(plain.der, certificate.subject_public_key_info)


def test_a_policy_without_ml_dsa_44_refuses_rather_than_fails() -> None:
    certificate = asn1core.parse_certificate(ML_DSA_44_CERTIFICATE)
    rules = {
        name: rule
        for name, rule in sigwire.verify.DEFAULT.rules.items()
        if name != sigwire.verify.policy.ML_DSA_44
    }
    narrow = sigwire.verify.Policy("no-ml-dsa-44", rules, "test")
    with pytest.raises(errors.SignaturePolicyRefused):
        check_signature_with_spki(
            ML_DSA_44_CERTIFICATE, certificate.subject_public_key_info, policy=narrow
        )
