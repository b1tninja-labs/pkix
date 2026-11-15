"""Row `extensions.unique`: one instance of an extension per certificate, CRL, CRL entry or request.

RFC 5280 section 4.2: "A certificate MUST NOT include more than one instance of a particular
extension." `asn1core.Certificate.extension()` answers with the first instance while a dictionary
built over `crl.extensions` keeps the last, so a document with two instances is read two ways. Every
document here is validly signed (re-signed after the OID of a decoy extension is patched into the
OID of the one it duplicates, because `cryptography` will not build a duplicate), so the only thing
that can refuse it is the uniqueness check.
"""

from __future__ import annotations

import datetime

import asn1core
import pytest
from builders import KEY, certificate, dn, oid
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from support import join, parts, tlv

from pkix import identity
from pkix.anchors import load_anchor
from pkix.errors import MalformedExtension
from pkix.extensions import (
    check_request_extensions,
    duplicate_extension,
    require_unique_extensions,
)
from pkix.result import PathInputs, path_walk, validate
from pkix.revocation import CrlChecker, RevocationRequest

AT = datetime.datetime(2025, 6, 1, tzinfo=datetime.UTC)
DECOY = "2.5.29.99"
SAN_OID = "2.5.29.17"
CRL_NUMBER_OID = "2.5.29.20"
REASON_OID = "2.5.29.21"
UNCHECKED = PathInputs(allow_unchecked_revocation=True)
CA_USAGE = x509.KeyUsage(False, False, False, False, False, True, True, False, False)
ROOT = certificate(
    dn("Root"),
    dn("Root"),
    [(x509.BasicConstraints(ca=True, path_length=None), True), (CA_USAGE, True)],
)
ANCHOR = load_anchor(ROOT.raw)


def _oid_der(dotted: str) -> bytes:
    arcs = [int(a) for a in dotted.split(".")]
    body = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        body.extend(reversed(chunk))
    return tlv(0x06, bytes(body))


def _patched(der: bytes, old: str, new: str, *, resign: bool) -> bytes:
    """`der` with the OID `old` rewritten to `new` (same length) and, if asked, re-signed by KEY."""
    top, _ = asn1core.decode(der, der=True)
    tbs, algorithm, signature = top.children
    content = tbs.content()
    assert content.count(_oid_der(old)) == 1
    content = content.replace(_oid_der(old), _oid_der(new))
    if not resign:
        return tlv(0x30, tlv(0x30, content) + algorithm.raw + signature.raw)
    value = KEY.sign(tlv(0x30, content), ec.ECDSA(hashes.SHA256()))
    return tlv(0x30, tlv(0x30, content) + algorithm.raw + tlv(0x03, b"\x00" + value))


def _two_sans() -> bytes:
    """A leaf under "Root" with a subjectAltName for good.example and a second one for evil.example."""
    evil = x509.SubjectAlternativeName([x509.DNSName("evil.example")]).public_bytes()
    leaf = certificate(
        dn("Leaf"),
        dn("Root"),
        [
            (x509.SubjectAlternativeName([x509.DNSName("good.example")]), False),
            (x509.UnrecognizedExtension(oid(DECOY), evil), False),
        ],
    )
    return _patched(leaf.raw, DECOY, SAN_OID, resign=True)


def _failed(result) -> tuple[str, str]:
    assert result.failure is not None
    return result.failure.step, result.failure.detail


def test_a_certificate_with_two_subject_alt_names_is_read_and_still_signed():
    der = _two_sans()
    # asn1core refuses the repeat outright since dk.ext-duplicate; lenient_values keeps it as a
    # Defect, which is the reading pkix._parse accepts so that pkix's own 4.2 check names it.
    with pytest.raises(asn1core.CertificateError, match="duplicate-extension"):
        asn1core.parse_certificate(der)
    parsed = asn1core.parse_certificate(der, lenient_values=True)
    assert [d.rule for d in parsed.defects] == ["duplicate-extension"]
    assert [e.dotted_oid for e in parsed.extensions].count(SAN_OID) == 2
    assert duplicate_extension(parsed.extensions) == SAN_OID


def test_path_walk_refuses_a_certificate_with_a_repeated_extension():
    result = path_walk([_two_sans()], ANCHOR, AT, UNCHECKED)
    assert not result.valid
    assert result.status == "invalid"
    step, detail = _failed(result)
    assert step == "4.2 extension uniqueness"
    assert SAN_OID in detail
    assert result.failure is not None
    assert result.failure.index == 1


def test_validate_refuses_the_two_san_certificate():
    result = validate([_two_sans()][0], [ANCHOR], AT, UNCHECKED)
    assert not result.valid
    assert _failed(result)[0] == "4.2 extension uniqueness"


def test_an_intermediate_with_a_repeated_extension_is_refused_too():
    usage = x509.UnrecognizedExtension(oid(DECOY), CA_USAGE.public_bytes())
    ca = certificate(
        dn("CA"),
        dn("Root"),
        [
            (x509.BasicConstraints(ca=True, path_length=None), True),
            (CA_USAGE, True),
            (usage, False),
        ],
    )
    doubled = _patched(ca.raw, DECOY, "2.5.29.15", resign=True)
    leaf = certificate(dn("Leaf"), dn("CA"))
    result = path_walk([leaf, doubled], ANCHOR, AT, UNCHECKED)
    assert _failed(result)[0] == "4.2 extension uniqueness"
    assert result.failure is not None
    assert result.failure.index == 1


def test_a_well_formed_certificate_still_validates():
    leaf = certificate(dn("Leaf"), dn("Root"))
    assert path_walk([leaf], ANCHOR, AT, UNCHECKED).valid


def test_service_identity_refuses_a_certificate_with_two_subject_alt_names():
    der = _two_sans()
    for host in ("good.example", "evil.example"):
        match = identity.verify_service_identity(der, host)
        assert not match.matched
        assert "more than one" in match.reason


def test_require_unique_extensions_names_the_oid_and_what_carried_it():
    parsed = asn1core.parse_certificate(_two_sans(), lenient_values=True)
    with pytest.raises(MalformedExtension, match=r"2.5.29.17"):
        require_unique_extensions(parsed.extensions, "a certificate")


def test_a_trust_anchor_certificate_with_a_repeated_extension_is_refused():
    usage = x509.UnrecognizedExtension(oid(DECOY), CA_USAGE.public_bytes())
    root = certificate(
        dn("Root"),
        dn("Root"),
        [
            (x509.BasicConstraints(ca=True, path_length=None), True),
            (CA_USAGE, True),
            (usage, False),
        ],
    )
    doubled = load_anchor(_patched(root.raw, DECOY, "2.5.29.15", resign=True))
    result = path_walk([certificate(dn("Leaf"), dn("Root"))], doubled, AT, UNCHECKED)
    assert not result.valid
    assert _failed(result)[0] == "extension syntax"
    assert "more than one" in _failed(result)[1]


# ---- CRLs and CRL entries------------------------------------------------------------------


LEAF = certificate(dn("Leaf"), dn("Root"))


def _crl(*, entry_reasons: bool = False, extra_number: bool = False) -> bytes:
    """A CRL by Root revoking LEAF for keyCompromise, optionally with a second CRLNumber or reasonCode."""
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(dn("Root"))
        .last_update(datetime.datetime(2025, 5, 1))
        .next_update(datetime.datetime(2026, 1, 1))
        .add_extension(x509.CRLNumber(1), False)
    )
    if extra_number:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(oid(DECOY), x509.CRLNumber(2).public_bytes()), False
        )
    entry = (
        x509.RevokedCertificateBuilder()
        .serial_number(LEAF.serial)
        .revocation_date(datetime.datetime(2025, 2, 1))
        .add_extension(x509.CRLReason(x509.ReasonFlags.key_compromise), False)
    )
    if entry_reasons:
        other = x509.CRLReason(x509.ReasonFlags.remove_from_crl).public_bytes()
        entry = entry.add_extension(x509.UnrecognizedExtension(oid(DECOY), other), False)
    der = (
        builder.add_revoked_certificate(entry.build())
        .sign(KEY, hashes.SHA256())
        .public_bytes(Encoding.DER)
    )
    if extra_number:
        der = _patched(der, DECOY, CRL_NUMBER_OID, resign=True)
    if entry_reasons:
        der = _patched(der, DECOY, REASON_OID, resign=True)
    return der


def _answer(crl: bytes):
    checker = CrlChecker([crl], certificates=[ROOT])
    return checker(
        RevocationRequest(
            certificate=LEAF,
            issuer_name=ROOT.subject,
            issuer_spki=ROOT.subject_public_key_info,
            issuer_certificate=ROOT,
            at=AT,
            index=1,
            anchor=ANCHOR,
        )
    )


def test_a_crl_with_a_repeated_extension_is_not_used():
    assert _answer(_crl()).status == "revoked"
    doubled = _answer(_crl(extra_number=True))
    assert doubled.status == "undetermined"
    assert "more than one" in doubled.reason


def test_a_crl_entry_with_a_repeated_extension_is_not_used():
    doubled = _answer(_crl(entry_reasons=True))
    assert doubled.status == "undetermined"
    assert "more than one" in doubled.reason


# ---- certification requests ----------------------------------------------------------------


def _csr(*, twice: bool) -> asn1core.CertificationRequest:
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "req")])
    )
    builder = builder.add_extension(
        x509.SubjectAlternativeName([x509.DNSName("good.example")]), False
    )
    if twice:
        evil = x509.SubjectAlternativeName([x509.DNSName("evil.example")]).public_bytes()
        builder = builder.add_extension(x509.UnrecognizedExtension(oid(DECOY), evil), False)
    der = builder.sign(KEY, hashes.SHA256()).public_bytes(Encoding.DER)
    if twice:
        # certificationRequestInfo is the first child, as the TBS part of a certificate is.
        der = _patched(der, DECOY, SAN_OID, resign=False)
    return asn1core.parse_csr(der)


def test_a_request_with_a_repeated_requested_extension_is_refused():
    check_request_extensions(_csr(twice=False))
    with pytest.raises(MalformedExtension, match=r"2.5.29.17"):
        check_request_extensions(_csr(twice=True))


def test_only_a_repeated_extension_is_let_through_to_pkixs_own_check():
    """`pkix._parse` re-reads leniently only when the repeat is the sole defect: a certificate that
    also breaks a value alphabet is refused by the strict read, as before."""
    from pkix import _parse

    assert _parse.parse_certificate(_two_sans()).defects
    tbs, rest = parts(_two_sans())
    assert b"\x0c\x04Leaf" in tbs  # the subject CN, a UTF8String
    bad = join(tbs.replace(b"\x0c\x04Leaf", b"\x13\x04Le&f", 1), rest)  # PrintableString with "&"
    with pytest.raises(asn1core.Asn1Error):
        _parse.parse_certificate(bad)
