"""`usage.path_permits_purpose`: extended key usage along a path, under a named verifier's model.

The leaf rules are RFC 5280 sec. 4.2.1.12 para. 7 to 9 (serverAuth's key usage note as corrected by
verified erratum 6414); the CA and trust anchor rules are each model's: Go `crypto/x509`
(`Certificate.Verify`, `checkChainForKeyUsage`) and OpenSSL (`openssl-verification-options`).
Certificates are minted with `tests/builders.py`; the malformed and repeated extensions, which
`cryptography` will not encode, with `asn1core.build` directly.
"""

from __future__ import annotations

import dataclasses
import datetime

import asn1core
import asn1core.build
import builders
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import ExtendedKeyUsageOID

from pkix import usage
from pkix.anchors import load_anchor
from pkix.errors import MalformedExtension

MODELS = [usage.GO_CRYPTO_X509, usage.OPENSSL_VERIFY]

SERVER = usage.ID_KP_SERVER_AUTH
CLIENT = usage.ID_KP_CLIENT_AUTH
CODE = usage.ID_KP_CODE_SIGNING
EMAIL = usage.ID_KP_EMAIL_PROTECTION
ANY = usage.ANY_EXTENDED_KEY_USAGE
UNKNOWN = "1.3.6.1.4.1.55555.1"  # a private-arc purpose neither verifier knows

_FLAGS = (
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


def ku(*flags: str) -> builders.Extension:
    values = {flag: flag in flags for flag in _FLAGS}
    return x509.KeyUsage(**values), True


def eku(*oids: str) -> builders.Extension:
    return x509.ExtendedKeyUsage([x509.ObjectIdentifier(o) for o in oids]), False


CA = (x509.BasicConstraints(ca=True, path_length=None), True)


def leaf(*extensions: builders.Extension) -> asn1core.Certificate:
    return builders.certificate(builders.dn("leaf"), builders.dn("intermediate"), extensions)


def intermediate(*extensions: builders.Extension) -> asn1core.Certificate:
    return builders.certificate(builders.dn("intermediate"), builders.dn("root"), [CA, *extensions])


def root(*extensions: builders.Extension) -> asn1core.Certificate:
    return builders.certificate(builders.dn("root"), builders.dn("root"), [CA, *extensions])


def raw_certificate(extensions: list[tuple[str, bytes]], *, ca: bool) -> bytes:
    """A certificate carrying extension values `cryptography` would not encode, as DER."""
    algorithm = asn1core.build.algorithm_identifier(builders.ECDSA_SHA256)
    specs = [asn1core.build.extension(o, v, critical=False) for o, v in extensions]
    if ca:
        specs.insert(0, asn1core.build.basic_constraints(True, critical=True))
    tbs = asn1core.build.tbs_certificate(
        serial=x509.random_serial_number(),
        signature_algorithm=algorithm,
        issuer=builders.dn("root").public_bytes(),
        not_before=builders.NOT_BEFORE,
        not_after=builders.NOT_BEFORE + datetime.timedelta(days=30),
        subject=builders.dn("raw").public_bytes(),
        subject_public_key_info=builders.KEY.public_key().public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo
        ),
        extensions=specs,
        version=3,
        profile="der",
    )
    signature = builders.KEY.sign(tbs, ec.ECDSA(hashes.SHA256()))
    return asn1core.build.certificate(tbs, algorithm, signature)


@pytest.mark.parametrize("model", MODELS)
def test_path_permits_purpose_judges_each_intermediate_by_its_extended_key_usage(model):
    """The lead test: one decision per outcome, for a purpose both models check at a CA."""
    end = leaf(eku(SERVER))

    unrestricted = usage.path_permits_purpose([end, intermediate()], SERVER, model=model)
    assert unrestricted.permitted
    assert [f.outcome for f in unrestricted.findings] == ["permits", "unrestricted"]
    assert unrestricted.findings[1].extended_key_usage is None
    assert [f.role for f in unrestricted.findings] == ["leaf", "ca"]

    listed = usage.path_permits_purpose(
        [end, intermediate(eku(CLIENT, SERVER))], SERVER, model=model
    )
    assert listed.permitted
    assert listed.findings[1].outcome == "permits"
    assert listed.findings[1].extended_key_usage == (CLIENT, SERVER)

    wildcard = usage.path_permits_purpose([end, intermediate(eku(ANY))], SERVER, model=model)
    assert wildcard.permitted
    assert wildcard.findings[1].outcome == "any"
    assert wildcard.findings[1].any_extended_key_usage

    lacking = usage.path_permits_purpose([end, intermediate(eku(CLIENT))], SERVER, model=model)
    assert not lacking.permitted
    assert lacking.findings[1].outcome == "excludes"
    assert lacking.findings[1].blocks
    assert not lacking.findings[0].blocks
    assert lacking.model is model
    assert lacking.purpose == SERVER


@pytest.mark.parametrize("model", MODELS)
def test_a_present_leaf_extended_key_usage_must_list_the_purpose(model):
    """RFC 5280 sec. 4.2.1.12 para. 7, and para. 8's anyExtendedKeyUsage, under every model."""
    ca = intermediate()
    excluded = usage.path_permits_purpose([leaf(eku(CLIENT)), ca], SERVER, model=model)
    assert not excluded.permitted
    assert excluded.findings[0].outcome == "excludes"

    absent = usage.path_permits_purpose([leaf()], SERVER, model=model)
    assert absent.permitted
    assert absent.findings[0].outcome == "unrestricted"

    wildcard = usage.path_permits_purpose([leaf(eku(ANY)), ca], SERVER, model=model)
    assert wildcard.permitted
    assert wildcard.findings[0].outcome == "any"

    # OpenSSL does not check a CA certificate for codeSigning, but the leaf is RFC 5280's.
    code = usage.path_permits_purpose([leaf(eku(SERVER)), ca], CODE, model=model)
    assert not code.permitted
    assert code.findings[0].outcome == "excludes"


@pytest.mark.parametrize("model", MODELS)
def test_the_leaf_key_usage_must_be_consistent_with_the_purpose(model):
    """RFC 5280 sec. 4.2.1.12 para. 9, with serverAuth's note as verified erratum 6414 reads it."""

    def judge(*bits: str, purpose: str = SERVER, extended: bool = True) -> usage.PurposeVerdict:
        extensions = [ku(*bits)] if bits else []
        if extended:
            extensions.append(eku(purpose))
        return usage.path_permits_purpose([leaf(*extensions)], purpose, model=model)

    cert_sign = judge("key_cert_sign")
    assert not cert_sign.permitted
    assert cert_sign.findings[0].outcome == "permits"
    assert cert_sign.findings[0].key_usage_consistency == "inconsistent"
    assert cert_sign.findings[0].key_usage == frozenset({"keyCertSign"})

    for bits in (("digital_signature",), ("key_encipherment",), ("key_agreement",)):
        verdict = judge(*bits)
        assert verdict.permitted, bits
        assert verdict.findings[0].key_usage_consistency == "consistent"

    # A bit outside the note does not make the named one unusable.
    assert judge("digital_signature", "key_cert_sign").permitted
    # codeSigning's note names only digitalSignature (para. 15).
    assert not judge("key_encipherment", purpose=CODE).permitted
    assert judge("digital_signature", purpose=CODE).permitted
    # clientAuth's note (para. 14) does not name keyEncipherment.
    assert not judge("key_encipherment", purpose=CLIENT).permitted
    # Para. 9 is about a certificate carrying both extensions.
    alone = judge("key_cert_sign", extended=False)
    assert alone.permitted
    assert alone.findings[0].key_usage_consistency == "not-applicable"
    # A purpose para. 13 to 18 give no note for is not judged.
    unnoted = judge("key_cert_sign", purpose=UNKNOWN)
    assert unnoted.permitted
    assert unnoted.findings[0].key_usage_consistency == "not-judged"


def test_openssl_ignores_a_ca_extended_key_usage_for_code_signing_but_not_for_server_auth():
    end_code = leaf(eku(CODE))
    ca = intermediate(eku(SERVER))
    code = usage.path_permits_purpose([end_code, ca], CODE, model=usage.OPENSSL_VERIFY)
    assert code.permitted
    assert code.findings[1].outcome == "not-checked"
    assert code.findings[1].extended_key_usage == (SERVER,)
    assert code.findings[1].key_usage_consistency is None
    assert not usage.path_permits_purpose(
        [end_code, ca], CODE, model=usage.GO_CRYPTO_X509
    ).permitted

    for purpose in (SERVER, CLIENT, EMAIL):
        other = CLIENT if purpose == SERVER else SERVER
        verdict = usage.path_permits_purpose(
            [leaf(eku(purpose)), intermediate(eku(other))], purpose, model=usage.OPENSSL_VERIFY
        )
        assert not verdict.permitted, purpose
        assert verdict.findings[1].outcome == "excludes"


def test_openssl_checks_the_trust_anchor():
    path = [leaf(eku(SERVER)), intermediate()]
    anchor_cert = root(eku(CLIENT))
    for anchor in (anchor_cert, anchor_cert.raw, load_anchor(anchor_cert.raw)):
        verdict = usage.path_permits_purpose(
            path, SERVER, model=usage.OPENSSL_VERIFY, anchor=anchor
        )
        assert not verdict.permitted
        assert verdict.findings[2].role == "anchor"
        assert verdict.findings[2].position == 2
        assert verdict.findings[2].outcome == "excludes"
    assert usage.path_permits_purpose(path, SERVER, model=usage.OPENSSL_VERIFY).permitted
    assert usage.path_permits_purpose(
        path, SERVER, model=usage.OPENSSL_VERIFY, anchor=root(eku(SERVER))
    ).permitted
    code = usage.path_permits_purpose(
        [leaf(eku(CODE))], CODE, model=usage.OPENSSL_VERIFY, anchor=anchor_cert
    )
    assert code.permitted
    assert code.findings[1].outcome == "not-checked"


def test_go_checks_the_root():
    verdict = usage.path_permits_purpose(
        [leaf(eku(CODE)), intermediate()], CODE, model=usage.GO_CRYPTO_X509, anchor=root(eku(EMAIL))
    )
    assert not verdict.permitted
    assert verdict.findings[2].outcome == "excludes"
    assert usage.path_permits_purpose(
        [leaf(eku(CODE)), intermediate()], CODE, model=usage.GO_CRYPTO_X509, anchor=root(eku(ANY))
    ).permitted


def test_an_anchor_without_a_certificate_is_not_checked():
    anchor = dataclasses.replace(load_anchor(root(eku(CLIENT)).raw), certificate=None)
    for model in MODELS:
        verdict = usage.path_permits_purpose([leaf()], SERVER, model=model, anchor=anchor)
        assert verdict.permitted
        assert verdict.findings[1].outcome == "not-checked"


def test_an_unknown_only_extended_key_usage_restricts_an_intermediate_to_nothing_under_go():
    path = [leaf(eku(SERVER)), intermediate(eku(UNKNOWN))]
    go = usage.path_permits_purpose(path, SERVER, model=usage.GO_CRYPTO_X509)
    assert not go.permitted
    assert go.findings[1].outcome == "excludes"
    assert go.findings[1].extended_key_usage == (UNKNOWN,)
    code = usage.path_permits_purpose(
        [leaf(), intermediate(eku(UNKNOWN))], CODE, model=usage.GO_CRYPTO_X509
    )
    assert not code.permitted


@pytest.mark.parametrize("model", MODELS)
@pytest.mark.parametrize("value", [b"\x30\x00", b"\x04\x00", b"\x30\x03\x02\x01\x01"])
def test_a_malformed_extended_key_usage_is_refused(model, value):
    bad_ca = raw_certificate([("2.5.29.37", value)], ca=True)
    bad_leaf = raw_certificate([("2.5.29.37", value)], ca=False)
    with pytest.raises(MalformedExtension, match="extKeyUsage"):
        usage.path_permits_purpose([leaf(), bad_ca], SERVER, model=model)
    with pytest.raises(MalformedExtension, match="extKeyUsage"):
        usage.path_permits_purpose([bad_leaf], SERVER, model=model)
    # Refused even where the model would not have looked at it.
    with pytest.raises(MalformedExtension, match="extKeyUsage"):
        usage.path_permits_purpose([leaf(), bad_ca], CODE, model=model)


def test_a_repeated_extended_key_usage_is_refused():
    value = x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]).public_bytes()
    repeated = raw_certificate([("2.5.29.37", value), ("2.5.29.37", value)], ca=False)
    with pytest.raises(MalformedExtension, match="more than one instance"):
        usage.path_permits_purpose([repeated], SERVER, model=usage.GO_CRYPTO_X509)


def test_the_model_is_required():
    with pytest.raises(TypeError):
        usage.path_permits_purpose([leaf()], SERVER)
    with pytest.raises(TypeError):
        usage.path_permits_purpose([leaf()], SERVER, model="go-crypto-x509")


def test_inputs_that_are_not_a_path_or_a_purpose_are_refused():
    end = leaf()
    for purpose in ("", "serverAuth", "1"):
        with pytest.raises(ValueError, match="OID"):
            usage.path_permits_purpose([end], purpose, model=usage.GO_CRYPTO_X509)
    with pytest.raises(ValueError, match="anyExtendedKeyUsage is not a purpose"):
        usage.path_permits_purpose([end], ANY, model=usage.GO_CRYPTO_X509)
    with pytest.raises(ValueError, match="non-empty sequence"):
        usage.path_permits_purpose([], SERVER, model=usage.GO_CRYPTO_X509)
    with pytest.raises(ValueError, match="non-empty sequence"):
        usage.path_permits_purpose(end.raw, SERVER, model=usage.GO_CRYPTO_X509)
    with pytest.raises(TypeError):
        usage.path_permits_purpose(["leaf"], SERVER, model=usage.GO_CRYPTO_X509)


def test_each_verdict_cites_its_model_source():
    path = [leaf(eku(SERVER)).raw]
    go = usage.path_permits_purpose(path, SERVER, model=usage.GO_CRYPTO_X509)
    openssl = usage.path_permits_purpose(path, SERVER, model=usage.OPENSSL_VERIFY)
    assert "checkChainForKeyUsage" in go.source
    assert "openssl-verification-options" in openssl.source
    assert go.source == usage.GO_CRYPTO_X509.source
