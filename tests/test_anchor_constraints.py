"""Trust anchor constraints: RFC 5280 sec. 6.1.1 (h) and (i) as RFC 5937 sec. 3.2 extends them.

Review B finding 2 (ROADMAP row `anchors.anchor_name_constraints()`): `load_anchor(name_restriction=...)` stored a
permitted subtree that no code read, and a nameConstraints extension on the anchor certificate was
ignored, so an anchor the caller believed restricted validated any name. These tests build the
chain with `builders` (one key signs everything) and change only the names.
"""

from __future__ import annotations

import datetime
import ipaddress

import pytest
from builders import certificate
from cryptography import x509
from cryptography.x509.oid import NameOID

from pkix.anchors import load_anchor
from pkix.names import GeneralName, NameConstraints, Subtree
from pkix.result import PathInputs, path_walk, validate

UNCHECKED = PathInputs(allow_unchecked_revocation=True)

AT = datetime.datetime(2025, 6, 1, tzinfo=datetime.UTC)
CA_USAGE = x509.KeyUsage(
    digital_signature=False,
    content_commitment=False,
    key_encipherment=False,
    data_encipherment=False,
    key_agreement=False,
    key_cert_sign=True,
    crl_sign=True,
    encipher_only=False,
    decipher_only=False,
)
CA = [(x509.BasicConstraints(ca=True, path_length=None), True), (CA_USAGE, True)]
STEP = "6.1.1(h)-(i) trust anchor constraints"


def org(o: str, cn: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, o),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


def anchor_der(*extra: tuple[x509.ExtensionType, bool]) -> bytes:
    return certificate(org("Example", "Root"), org("Example", "Root"), [*CA, *extra]).raw


def path_under(leaf_org: str, *sans: x509.GeneralName):
    inter = certificate(org("Example", "CA"), org("Example", "Root"), CA)
    ext = [(x509.SubjectAlternativeName(list(sans)), False)] if sans else []
    return [certificate(org(leaf_org, "Leaf"), org("Example", "CA"), ext), inter]


def failure_of(result) -> str:
    assert result.failure is not None
    return f"{result.failure.step}: {result.failure.detail}"


def test_a_directory_restriction_on_the_anchor_is_enforced():
    anchor = load_anchor(anchor_der(), name_restriction="dn:O=Example")
    assert path_walk(path_under("Example"), anchor, AT, UNCHECKED).valid
    refused = path_walk(path_under("Evil"), anchor, AT)
    assert refused.status == "invalid"
    assert "6.1.3(b)-(c) name constraints" in failure_of(refused)
    assert "not permitted" in failure_of(refused)
    # validate() reaches the same answer through discovery.
    leaf, inter = path_under("Evil")
    assert validate(leaf, [anchor], AT, intermediates=[inter]).status == "invalid"


def test_an_email_and_an_ip_restriction_are_enforced_under_their_own_name_types():
    mail = load_anchor(anchor_der(), name_restriction="email:example.com")
    inside = path_under("Example", x509.RFC822Name("u@example.com"))
    outside = path_under("Example", x509.RFC822Name("u@evil.example"))
    assert path_walk(inside, mail, AT).status == "valid"
    assert path_walk(outside, mail, AT).status == "invalid"

    net = load_anchor(anchor_der(), name_restriction="ip:10.0.0.0/8")
    assert path_walk(
        path_under("Example", x509.IPAddress(ipaddress.ip_address("10.1.2.3"))), net, AT, UNCHECKED
    ).valid
    assert (
        path_walk(
            path_under("Example", x509.IPAddress(ipaddress.ip_address("192.0.2.1"))), net, AT
        ).status
        == "invalid"
    )


def test_an_unusable_restriction_is_refused_when_the_anchor_is_loaded():
    with pytest.raises(ValueError, match="distinguished name"):
        load_anchor(anchor_der(), name_restriction="dn:not a name")
    with pytest.raises(ValueError, match="ip"):
        load_anchor(anchor_der(), name_restriction="ip:10.0.0.0/33")


def test_the_restriction_and_the_callers_initial_constraints_both_apply():
    anchor = load_anchor(anchor_der(), name_restriction="dn:O=Example")
    only_corp = NameConstraints(
        permitted={
            "dNSName": (Subtree(GeneralName("dNSName", "corp.example")),),
        }
    )
    inputs = PathInputs(initial_name_constraints=only_corp)
    ok = path_under("Example", x509.DNSName("a.corp.example"))
    assert path_walk(ok, anchor, AT, inputs).status == "valid"
    assert path_walk(
        path_under("Example", x509.DNSName("a.evil.example")), anchor, AT, inputs
    ).status == ("invalid")
    assert path_walk(
        path_under("Evil", x509.DNSName("a.corp.example")), anchor, AT, inputs
    ).status == ("invalid")


def test_a_critical_name_constraints_extension_on_the_anchor_certificate_is_applied():
    nc = x509.NameConstraints(
        permitted_subtrees=[x509.DNSName("example.com")],
        excluded_subtrees=[x509.DNSName("private.example.com")],
    )
    anchor = load_anchor(anchor_der((nc, True)))
    assert path_walk(
        path_under("Example", x509.DNSName("www.example.com")), anchor, AT, UNCHECKED
    ).valid
    outside = path_walk(path_under("Example", x509.DNSName("www.evil.test")), anchor, AT)
    assert outside.status == "invalid"
    assert "not permitted" in failure_of(outside)
    excluded = path_walk(path_under("Example", x509.DNSName("a.private.example.com")), anchor, AT)
    assert excluded.status == "invalid"
    assert "excluded" in failure_of(excluded)
    # The constraint is recorded as a step of its own, so the answer says it was applied.
    assert any(step.step == STEP and step.outcome == "ok" for step in outside.steps)


def test_a_non_critical_name_constraints_extension_on_the_anchor_is_applied_too():
    """RFC 5937 sec. 3.2 says "associated with the trust anchor", not "critical": criticality is
    the instruction to a relying party that cannot process the extension, and pkix can."""
    nc = x509.NameConstraints(
        permitted_subtrees=[x509.DNSName("example.com")], excluded_subtrees=None
    )
    anchor = load_anchor(anchor_der((nc, False)))
    assert path_walk(path_under("Example", x509.DNSName("www.evil.test")), anchor, AT).status == (
        "invalid"
    )


def test_enforcement_can_be_switched_off_by_name_and_is_on_by_default():
    nc = x509.NameConstraints(
        permitted_subtrees=[x509.DNSName("example.com")], excluded_subtrees=None
    )
    anchor = load_anchor(anchor_der((nc, True)))
    elsewhere = path_under("Example", x509.DNSName("www.evil.test"))
    assert PathInputs().enforce_trust_anchor_constraints is True
    assert path_walk(elsewhere, anchor, AT).status == "invalid"
    off = PathInputs(enforce_trust_anchor_constraints=False, allow_unchecked_revocation=True)
    assert path_walk(elsewhere, anchor, AT, off).valid
    # The flag is RFC 5937's: it concerns constraints carried by the anchor certificate. A
    # restriction the caller passed to load_anchor is the caller's own input and always applies.
    restricted = load_anchor(anchor_der(), name_restriction="dn:O=Example")
    assert path_walk(path_under("Evil"), restricted, AT, off).status == "invalid"


def test_a_malformed_name_constraints_extension_on_the_anchor_fails_the_path():
    bad = x509.UnrecognizedExtension(x509.ObjectIdentifier("2.5.29.30"), b"\x30\x00")
    anchor = load_anchor(anchor_der((bad, True)))
    result = path_walk(path_under("Example"), anchor, AT)
    assert result.status == "invalid"
    assert not result.valid
    assert "extension syntax" in failure_of(result)
