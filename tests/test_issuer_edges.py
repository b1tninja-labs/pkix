"""Issuer edges over a bag of certificates (RFC 5280 sec. 6.1.3(a), 7.1, 4.2.1.1, 4.2.1.2).

`chain.issuer_edges` answers "which certificate in this bag issued which" for a caller that maps
trust anchors and must not parse PKI itself. The edge is drawn by name, under sec. 7.1's match; the
signature, the key identifiers and cA are evidence recorded on it. Certificates are minted with
`cryptography` because pkix verifies and never signs; the real ISRG fixtures supply one recorded
cross-certificate.
"""

from __future__ import annotations

import datetime
import itertools
import pathlib

import asn1core
import pytest
import sigwire.verify
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.name import _ASN1Type
from cryptography.x509.oid import NameOID
from support import replace_everywhere

from pkix import errors
from pkix.chain import IssuerEdge, issuer_edges

FIX = pathlib.Path(__file__).resolve().parent / "fixtures"
_NOT_BEFORE = datetime.datetime(2024, 1, 1)

type Key = ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey

# Leave the extension out, rather than write one: the sentinel keeps "absent" distinct from b"".
_AUTO = object()


def cn(text: str, kind: _ASN1Type = _ASN1Type.UTF8String) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text, _type=kind)])


def build(
    subject: x509.Name,
    issuer: x509.Name,
    key: Key,
    issuer_key: Key,
    *,
    ca: bool | None = True,
    ski: object = _AUTO,
    aki: bytes | None = None,
) -> bytes:
    """A v3 certificate signed with `issuer_key`. `ski=_AUTO` derives the SKI by sec. 4.2.1.2 (1);
    `ski=None` leaves it out; `aki` is the keyIdentifier to put in an AKI, or None for no AKI."""
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOT_BEFORE)
        .not_valid_after(_NOT_BEFORE + datetime.timedelta(days=3650))
    )
    if ca is not None:
        builder = builder.add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
    if ski is _AUTO:
        builder = builder.add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False
        )
    elif isinstance(ski, bytes):
        builder = builder.add_extension(x509.SubjectKeyIdentifier(ski), False)
    if aki is not None:
        builder = builder.add_extension(x509.AuthorityKeyIdentifier(aki, None, None), False)
    return builder.sign(issuer_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def ski_of(key: Key) -> bytes:
    return x509.SubjectKeyIdentifier.from_public_key(key.public_key()).digest


def pairs(edges: tuple[IssuerEdge, ...]) -> set[tuple[int, int]]:
    """(issuer, subject) for every edge."""
    return {(edge.issuer, edge.subject) for edge in edges}


def edge(edges: tuple[IssuerEdge, ...], issuer: int, subject: int) -> IssuerEdge:
    (found,) = [e for e in edges if (e.issuer, e.subject) == (issuer, subject)]
    return found


@pytest.fixture(scope="module")
def keys() -> list[ec.EllipticCurvePrivateKey]:
    return [ec.generate_private_key(ec.SECP256R1()) for _ in range(5)]


@pytest.fixture(scope="module")
def chain3(keys: list[ec.EllipticCurvePrivateKey]) -> tuple[bytes, bytes, bytes]:
    root_key, inter_key, leaf_key = keys[:3]
    root = build(cn("Root"), cn("Root"), root_key, root_key)
    inter = build(cn("Inter"), cn("Root"), inter_key, root_key, aki=ski_of(root_key))
    leaf = build(cn("leaf"), cn("Inter"), leaf_key, inter_key, ca=False, aki=ski_of(inter_key))
    return root, inter, leaf


def test_a_three_certificate_chain_gives_two_edges_and_the_root_self_edge(
    chain3: tuple[bytes, bytes, bytes],
) -> None:
    root, inter, leaf = chain3
    edges = issuer_edges([leaf, root, inter])  # bag order is not chain order
    assert pairs(edges) == {(1, 1), (1, 2), (2, 0)}
    assert all(e.verified for e in edges)
    assert [(e.subject, e.issuer) for e in edges] == sorted((e.subject, e.issuer) for e in edges)
    self_edge = edge(edges, 1, 1)
    assert self_edge.self_edge
    assert self_edge.self_signed
    assert self_edge.self_issued
    # sec. 4.2.1.1: a self-signed certificate MAY omit the AKI, so there is nothing to compare.
    assert self_edge.key_identifiers == "absent"
    for issued in (edge(edges, 1, 2), edge(edges, 2, 0)):
        assert not issued.self_edge
        assert not issued.self_signed
        assert not issued.self_issued
        assert issued.key_identifiers == "agree"
        assert issued.issuer_may_issue
        assert issued.signature_result is not None
        assert issued.signature_result.scheme == "ecdsa"
        assert issued.reason is None


def test_a_cross_signed_pair_yields_edges_from_both_issuers(
    keys: list[ec.EllipticCurvePrivateKey],
) -> None:
    a_key, b_key, x_key, leaf_key = keys[:4]
    a = build(cn("Root A"), cn("Root A"), a_key, a_key)
    b = build(cn("Root B"), cn("Root B"), b_key, b_key)
    # One CA, one name, one key, certified by two roots.
    x_by_a = build(cn("CA X"), cn("Root A"), x_key, a_key, aki=ski_of(a_key))
    x_by_b = build(cn("CA X"), cn("Root B"), x_key, b_key, aki=ski_of(b_key))
    leaf = build(cn("leaf"), cn("CA X"), leaf_key, x_key, ca=False, aki=ski_of(x_key))
    edges = issuer_edges([a, b, x_by_a, x_by_b, leaf])
    assert pairs(edges) == {(0, 0), (1, 1), (0, 2), (1, 3), (2, 4), (3, 4)}
    assert all(e.verified for e in edges)


def test_a_name_match_with_a_wrong_signature_is_present_but_not_verified(
    keys: list[ec.EllipticCurvePrivateKey], chain3: tuple[bytes, bytes, bytes]
) -> None:
    root, inter, leaf = chain3
    # Same subject name as the intermediate, a different key: the names link, the signature doesn't.
    impostor = build(cn("Inter"), cn("Root"), keys[4], keys[0])
    edges = issuer_edges([root, inter, leaf, impostor])
    genuine, forged = edge(edges, 1, 2), edge(edges, 3, 2)
    assert genuine.verified
    assert forged.signature == "invalid"
    assert not forged.verified
    assert forged.signature_result is None
    assert forged.reason
    # Dropping the edge is the caller's one-line filter.
    assert pairs(tuple(e for e in edges if e.verified)) == {(0, 0), (0, 1), (0, 3), (1, 2)}


def test_an_unsupported_algorithm_is_reported_as_unsupported_not_invalid(
    keys: list[ec.EllipticCurvePrivateKey],
) -> None:
    root_key, inter_key = keys[:2]
    root = build(cn("Root"), cn("Root"), root_key, root_key)
    inter = build(cn("Inter"), cn("Root"), inter_key, root_key)
    ecdsa_sha256 = bytes.fromhex("300a06082a8648ce3d040302")
    unknown = bytes.fromhex("300a06082a0304050607080a")  # 1.2.3.4.5.6.7.8.10
    odd = replace_everywhere(inter, ecdsa_sha256, unknown)
    found = edge(issuer_edges([root, odd]), 0, 1)
    assert found.signature == "unsupported"
    assert not found.verified


def test_a_policy_refusal_is_its_own_outcome_and_the_policy_is_the_callers() -> None:
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # noqa: S505
    child = ec.generate_private_key(ec.SECP256R1())
    root = build(cn("Old Root"), cn("Old Root"), weak, weak)
    inter = build(cn("Inter"), cn("Old Root"), child, weak)
    refused = edge(issuer_edges([root, inter]), 0, 1)
    assert refused.signature == "policy_refused"
    assert not refused.verified
    legacy = edge(issuer_edges([root, inter], policy=sigwire.verify.LEGACY), 0, 1)
    assert legacy.verified
    assert legacy.signature_result is not None
    assert legacy.signature_result.key == "RSA-1024"


def test_a_key_identifier_mismatch_is_evidence_and_does_not_drop_a_verified_edge(
    keys: list[ec.EllipticCurvePrivateKey],
) -> None:
    root_key, inter_key = keys[:2]
    root = build(cn("Root"), cn("Root"), root_key, root_key)
    # RFC 4158 sec. 5.3: key identifiers "cannot be used to eliminate certificates".
    inter = build(cn("Inter"), cn("Root"), inter_key, root_key, aki=b"\x01" * 20)
    no_ski_root = build(cn("Root"), cn("Root"), root_key, root_key, ski=None)
    edges = issuer_edges([root, inter, no_ski_root])
    mismatched = edge(edges, 0, 1)
    assert mismatched.verified
    assert mismatched.key_identifiers == "disagree"
    assert edge(edges, 2, 1).verified
    assert edge(edges, 2, 1).key_identifiers == "absent"


def test_name_matching_is_rfc5280_7_1_not_bytes(keys: list[ec.EllipticCurvePrivateKey]) -> None:
    root_key, inter_key = keys[:2]
    subject = cn("Example  CA", _ASN1Type.PrintableString)
    named_in_child = cn(" example ca ", _ASN1Type.UTF8String)
    root = build(subject, subject, root_key, root_key)
    inter = build(cn("Inter"), named_in_child, inter_key, root_key)
    parsed_root = asn1core.parse_certificate(root)
    parsed_inter = asn1core.parse_certificate(inter)
    assert parsed_root.subject.raw != parsed_inter.issuer.raw
    found = edge(issuer_edges([root, inter]), 0, 1)
    assert found.verified
    # Different spelling of a name that is not the same name links nothing.
    stranger = build(cn("Inter"), cn("Example CB"), inter_key, root_key)
    assert pairs(issuer_edges([root, stranger])) == {(0, 0)}


def test_ca_is_evidence_not_a_filter(keys: list[ec.EllipticCurvePrivateKey]) -> None:
    root_key, inter_key = keys[:2]
    # No basicConstraints at all, as on a version 1 root: the edge is drawn, cA is recorded.
    root = build(cn("Bare Root"), cn("Bare Root"), root_key, root_key, ca=None)
    inter = build(cn("Inter"), cn("Bare Root"), inter_key, root_key)
    found = edge(issuer_edges([root, inter]), 0, 1)
    assert found.verified
    assert not found.issuer_may_issue


def test_a_self_issued_certificate_that_does_not_self_verify_keeps_its_self_edge(
    keys: list[ec.EllipticCurvePrivateKey],
) -> None:
    old_key, new_key = keys[:2]
    old = build(cn("Rolling CA"), cn("Rolling CA"), old_key, old_key)
    # sec. 6.1: a CA "may issue a certificate to itself to support key rollover".
    new_by_old = build(cn("Rolling CA"), cn("Rolling CA"), new_key, old_key)
    edges = issuer_edges([old, new_by_old])
    assert pairs(edges) == {(0, 0), (0, 1), (1, 0), (1, 1)}
    rollover = edge(edges, 0, 1)
    assert rollover.verified
    assert rollover.self_issued
    assert not rollover.self_edge
    loop = edge(edges, 1, 1)
    assert loop.self_edge
    assert loop.signature == "invalid"
    assert not loop.self_signed
    assert edge(edges, 1, 0).signature == "invalid"


def test_isrg_root_x1_issues_the_x2_cross_certificate() -> None:
    x1 = (FIX / "anchors" / "isrg-root-x1.der").read_bytes()
    x2_cross = (FIX / "anchors" / "isrg-root-x2-cross-signed.der").read_bytes()
    edges = issuer_edges([x1, x2_cross])
    assert pairs(edges) == {(0, 0), (0, 1)}
    assert edge(edges, 0, 0).self_signed
    cross = edge(edges, 0, 1)
    assert cross.verified
    assert cross.key_identifiers == "agree"
    assert cross.issuer_may_issue
    assert cross.signature_result is not None
    assert cross.signature_result.scheme == "rsa-pkcs1v15"


def test_a_repeated_certificate_is_one_certificate(chain3: tuple[bytes, bytes, bytes]) -> None:
    root, inter, _ = chain3
    edges = issuer_edges([root, inter, root, asn1core.parse_certificate(inter)])
    assert pairs(edges) == {(0, 0), (0, 1)}
    assert issuer_edges([]) == ()


def test_garbage_is_refused_as_malformed(chain3: tuple[bytes, bytes, bytes]) -> None:
    with pytest.raises(errors.MalformedCertificate, match="certificate 1"):
        issuer_edges([chain3[0], b"\x30\x03\x02\x01"])
    with pytest.raises(TypeError, match="certificate 0"):
        issuer_edges(["not a certificate"])  # type: ignore[list-item]


def test_the_size_bounds_refuse(chain3: tuple[bytes, bytes, bytes]) -> None:
    root, inter, leaf = chain3
    with pytest.raises(errors.PkixLimitExceeded, match="more than 2 certificates"):
        issuer_edges([root, inter, leaf], max_certificates=2)
    # The bound is checked as the input is read, so an endless supply is refused, not exhausted.
    with pytest.raises(errors.PkixLimitExceeded):
        issuer_edges(itertools.repeat(root), max_certificates=100)
    # Three name-linked pairs, two allowed: refused before any signature is checked.
    with pytest.raises(errors.PkixLimitExceeded, match="3 name-linked pairs"):
        issuer_edges([root, inter, leaf], max_signature_checks=2)
    assert len(issuer_edges([root, inter, leaf], max_signature_checks=3)) == 3
    assert issubclass(errors.PkixLimitExceeded, errors.PkixError)
