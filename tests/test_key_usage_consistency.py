"""keyUsage against the subject key's algorithm: RFC 5480 sec. 3 with RFC 8813 sec. 3, RFC 9295 sec. 3.

Certificates are minted with `cryptography` for the key types it can put in a certificate (P-256,
Ed25519, Ed448, X25519, X448); id-ecDH and id-ecMQV keys it cannot, so those rules are fed the
OID and the parsed bit names directly.
"""

from __future__ import annotations

import datetime

import asn1core
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, x448, x25519
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from pkix.errors import KeyUsageInconsistent, MalformedExtension
from pkix.extensions import check_certificate_key_usage, check_key_usage_consistency

ISSUER_KEY = ec.generate_private_key(ec.SECP256R1())
NAME = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "key usage")])
NOT_BEFORE = datetime.datetime(2024, 1, 1)

EC_DH = "1.3.132.1.12"
EC_MQV = "1.3.132.1.13"

_FLAGS = (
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
_ARGS = (
    "digital_signature",
    "content_commitment",
    "key_encipherment",
    "data_encipherment",
    "key_agreement",
    "key_cert_sign",
    "crl_sign",
    "encipher_only",
    "decipher_only",
)


def _public(kind: str):
    if kind == "p256":
        return ec.generate_private_key(ec.SECP256R1()).public_key()
    if kind == "ed25519":
        return ed25519.Ed25519PrivateKey.generate().public_key()
    if kind == "ed448":
        return ed448.Ed448PrivateKey.generate().public_key()
    if kind == "x25519":
        return x25519.X25519PrivateKey.generate().public_key()
    assert kind == "x448"
    return x448.X448PrivateKey.generate().public_key()


def mint(kind: str, bits: set[str], *, ca: bool = False) -> asn1core.Certificate:
    """A certificate for a fresh `kind` key with exactly `bits` in keyUsage, signed by a P-256 key."""
    usage = x509.KeyUsage(**{arg: flag in bits for flag, arg in zip(_FLAGS, _ARGS, strict=True)})
    builder = (
        x509.CertificateBuilder()
        .subject_name(NAME)
        .issuer_name(NAME)
        .public_key(_public(kind))
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_BEFORE + datetime.timedelta(days=365))
        .add_extension(usage, critical=True)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    der = builder.sign(ISSUER_KEY, hashes.SHA256()).public_bytes(Encoding.DER)
    return asn1core.parse_certificate(der)


def refused(certificate: asn1core.Certificate) -> str:
    with pytest.raises(KeyUsageInconsistent) as caught:
        check_certificate_key_usage(certificate)
    return str(caught.value)


def test_the_refusal_is_a_malformed_extension():
    assert issubclass(KeyUsageInconsistent, MalformedExtension)


def test_absent_key_usage_is_never_refused():
    for oid in ("1.2.840.10045.2.1", EC_DH, EC_MQV, "1.3.101.110", "1.3.101.112"):
        check_key_usage_consistency(oid, None, ca=False)


def test_an_algorithm_no_rule_names_is_not_refused():
    # rsaEncryption: RFC 3279 sec. 2.3.1 is out of this function's scope.
    check_key_usage_consistency("1.2.840.113549.1.1.1", frozenset({"keyAgreement"}), ca=False)


# ---- id-ecPublicKey: RFC 5480 sec. 3, updated by RFC 8813 sec. 3


@pytest.mark.parametrize(
    "bits",
    [
        {"digitalSignature"},
        {"digitalSignature", "nonRepudiation", "keyAgreement"},
        {"keyAgreement", "encipherOnly"},
        {"keyAgreement", "decipherOnly"},
    ],
)
def test_ec_end_entity_permitted(bits):
    check_certificate_key_usage(mint("p256", bits))


def test_ec_ca_permitted():
    bits = {"digitalSignature", "nonRepudiation", "keyAgreement", "keyCertSign", "cRLSign"}
    check_certificate_key_usage(mint("p256", bits, ca=True))


@pytest.mark.parametrize("bit", ["keyEncipherment", "dataEncipherment"])
def test_ec_encipherment_is_refused_rfc8813_sec3(bit):
    assert "RFC 8813 sec. 3" in refused(mint("p256", {"digitalSignature", bit}))
    assert "RFC 8813 sec. 3" in refused(mint("p256", {"keyCertSign", bit}, ca=True))


# ---- id-ecDH and id-ecMQV: RFC 5480 sec. 3 with erratum 6670, RFC 8813 sec. 3


@pytest.mark.parametrize("oid", [EC_DH, EC_MQV])
@pytest.mark.parametrize(
    "bits", [{"keyAgreement"}, {"keyAgreement", "encipherOnly"}, {"keyAgreement", "decipherOnly"}]
)
def test_ecdh_ecmqv_permitted(oid, bits):
    check_key_usage_consistency(oid, frozenset(bits), ca=False)


@pytest.mark.parametrize("oid", [EC_DH, EC_MQV])
def test_ecdh_ecmqv_without_key_agreement_is_refused(oid):
    with pytest.raises(KeyUsageInconsistent, match="lacks keyAgreement"):
        check_key_usage_consistency(oid, frozenset({"encipherOnly"}), ca=False)


@pytest.mark.parametrize("oid", [EC_DH, EC_MQV])
@pytest.mark.parametrize(
    "bit",
    [
        "digitalSignature",
        "nonRepudiation",
        "keyEncipherment",  # "keyTransport" in the RFC text, verified erratum 6670
        "dataEncipherment",  # RFC 8813 sec. 3
        "keyCertSign",
        "cRLSign",
    ],
)
def test_ecdh_ecmqv_forbidden_bits_are_refused(oid, bit):
    with pytest.raises(KeyUsageInconsistent, match=r"RFC 5480 sec\. 3"):
        check_key_usage_consistency(oid, frozenset({"keyAgreement", bit}), ca=False)


@pytest.mark.parametrize("oid", [EC_DH, EC_MQV])
def test_ecdh_ecmqv_both_only_bits_are_refused(oid):
    usage = frozenset({"keyAgreement", "encipherOnly", "decipherOnly"})
    with pytest.raises(KeyUsageInconsistent, match="both encipherOnly and decipherOnly"):
        check_key_usage_consistency(oid, usage, ca=False)


# ---- id-X25519 and id-X448: RFC 9295 sec. 3 (new RFC 8410 sec. 5)


@pytest.mark.parametrize("kind", ["x25519", "x448"])
@pytest.mark.parametrize(
    "bits", [{"keyAgreement"}, {"keyAgreement", "encipherOnly"}, {"keyAgreement", "decipherOnly"}]
)
def test_xdh_permitted(kind, bits):
    check_certificate_key_usage(mint(kind, bits))


@pytest.mark.parametrize("kind", ["x25519", "x448"])
def test_xdh_without_key_agreement_is_refused(kind):
    assert "lacks keyAgreement" in refused(mint(kind, {"digitalSignature"}))


@pytest.mark.parametrize("kind", ["x25519", "x448"])
@pytest.mark.parametrize(
    "bit",
    [
        "digitalSignature",
        "nonRepudiation",
        "keyEncipherment",
        "dataEncipherment",
        "keyCertSign",
        "cRLSign",
    ],
)
def test_xdh_forbidden_bits_are_refused_rfc9295_sec3(kind, bit):
    message = refused(mint(kind, {"keyAgreement", bit}, ca=bit == "keyCertSign"))
    assert "RFC 9295 sec. 3" in message
    assert bit in message


@pytest.mark.parametrize("kind", ["x25519", "x448"])
def test_xdh_both_only_bits_are_refused(kind):
    message = refused(mint(kind, {"keyAgreement", "encipherOnly", "decipherOnly"}))
    assert "both encipherOnly and decipherOnly" in message


# ---- id-Ed25519 and id-Ed448: RFC 9295 sec. 3 (new RFC 8410 sec. 5)


@pytest.mark.parametrize("kind", ["ed25519", "ed448"])
@pytest.mark.parametrize(
    ("bits", "ca"),
    [
        ({"digitalSignature"}, False),  # end entity
        ({"nonRepudiation"}, False),
        ({"cRLSign"}, False),  # CRL issuer that is not a CA
        ({"cRLSign", "digitalSignature", "nonRepudiation"}, False),
        ({"keyCertSign"}, True),  # CA
        ({"keyCertSign", "cRLSign", "digitalSignature", "nonRepudiation"}, True),
    ],
)
def test_eddsa_permitted(kind, bits, ca):
    check_certificate_key_usage(mint(kind, bits, ca=ca))


@pytest.mark.parametrize("kind", ["ed25519", "ed448"])
@pytest.mark.parametrize("ca", [False, True])
@pytest.mark.parametrize("bit", ["keyEncipherment", "dataEncipherment", "keyAgreement"])
def test_eddsa_forbidden_bits_are_refused_rfc9295_sec3(kind, ca, bit):
    signing = {"keyCertSign"} if ca else {"digitalSignature"}
    message = refused(mint(kind, signing | {bit}, ca=ca))
    assert "RFC 9295 sec. 3" in message
    assert bit in message


@pytest.mark.parametrize("kind", ["ed25519", "ed448"])
@pytest.mark.parametrize("only", ["encipherOnly", "decipherOnly"])
def test_eddsa_only_bits_are_refused(kind, only):
    # cryptography will not mint encipherOnly without keyAgreement, so keyAgreement rides along;
    # the direct call pins the only-bit by itself.
    oid = "1.3.101.112" if kind == "ed25519" else "1.3.101.113"
    with pytest.raises(KeyUsageInconsistent, match=only):
        check_key_usage_consistency(oid, frozenset({"digitalSignature", only}), ca=False)
    assert only in refused(mint(kind, {"digitalSignature", "keyAgreement", only}))


@pytest.mark.parametrize("kind", ["ed25519", "ed448"])
def test_eddsa_ca_without_key_cert_sign_is_refused(kind):
    message = refused(mint(kind, {"cRLSign", "digitalSignature"}, ca=True))
    assert "lacks keyCertSign" in message


@pytest.mark.parametrize("kind", ["ed25519", "ed448"])
def test_eddsa_end_entity_with_key_cert_sign_is_refused(kind):
    assert "keyCertSign" in refused(mint(kind, {"digitalSignature", "keyCertSign"}))


@pytest.mark.parametrize("oid", ["1.3.101.112", "1.3.101.113"])
def test_eddsa_end_entity_needs_a_signing_bit(oid):
    # keyCertSign alone on a non-CA: none of nonRepudiation, digitalSignature, cRLSign.
    with pytest.raises(KeyUsageInconsistent, match="none of nonRepudiation"):
        check_key_usage_consistency(oid, frozenset({"keyCertSign"}), ca=False)
