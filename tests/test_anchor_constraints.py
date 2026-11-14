"""Trust anchor constraints: RFC 5280 sec. 6.1.1 (h) and (i) as RFC 5937 sec. 3.2 extends them.

Review B finding 2 (ROADMAP row `anchors.anchor_name_constraints()`): `load_anchor(name_restriction=...)` stored a
permitted subtree that no code read, and a nameConstraints extension on the anchor certificate was
ignored, so an anchor the caller believed restricted validated any name. These tests build the
chain with `builders` (one key signs everything) and change only the names.
"""

from __future__ import annotations

import datetime
import ipaddress

import asn1core
import asn1core.build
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


# ---- RFC 5937 sec. 3.2: the policy, inhibit and path length constraints of the anchor ------------

P1 = "2.16.840.1.101.3.2.1.48.1"
P2 = "2.16.840.1.101.3.2.1.48.2"
ANY = "2.5.29.32.0"
OFF = PathInputs(enforce_trust_anchor_constraints=False, allow_unchecked_revocation=True)


def policies(*oids: str) -> tuple[x509.ExtensionType, bool]:
    infos = [x509.PolicyInformation(x509.ObjectIdentifier(o), None) for o in oids]
    return x509.CertificatePolicies(infos), False


def custom_anchor(*extensions: tuple[x509.ExtensionType, bool], subject: x509.Name | None = None):
    name = org("Example", "Root") if subject is None else subject
    return load_anchor(certificate(name, name, list(extensions)).raw)


def policy_path(
    inter: tuple[x509.ExtensionType, bool] | None, leaf: tuple[x509.ExtensionType, bool] | None
):
    ca = [*CA] + ([inter] if inter else [])
    inter_cert = certificate(org("Example", "CA"), org("Example", "Root"), ca)
    leaf_cert = certificate(org("Example", "Leaf"), org("Example", "CA"), [leaf] if leaf else [])
    return [leaf_cert, inter_cert]


def test_a_require_explicit_policy_field_on_the_anchor_sets_initial_explicit_policy():
    """RFC 5937 sec. 2 and 3.2: a policyConstraints extension with requireExplicitPolicy present
    makes initial-explicit-policy true, whatever the skip value, so a path without policies fails."""
    constraints = x509.PolicyConstraints(require_explicit_policy=7, inhibit_policy_mapping=None)
    anchor = custom_anchor(*CA, (constraints, False))
    plain = custom_anchor(*CA)
    bare = policy_path(None, None)
    assert path_walk(bare, plain, AT, UNCHECKED).valid
    refused = path_walk(bare, anchor, AT, UNCHECKED)
    assert refused.status == "invalid"
    assert "policy" in failure_of(refused)
    assert path_walk(bare, anchor, AT, OFF).valid


def test_an_inhibit_policy_mapping_field_on_the_anchor_sets_initial_policy_mapping_inhibit():
    pair = asn1core.build.sequence(
        asn1core.build.object_identifier(P1), asn1core.build.object_identifier(P2)
    )
    mapping = x509.UnrecognizedExtension(
        x509.ObjectIdentifier("2.5.29.33"), asn1core.build.sequence(pair)
    )
    path = policy_path(None, policies(P2))
    # The intermediate carries the policy it maps from and the mapping to the leaf's policy.
    inter_cert = certificate(
        org("Example", "CA"), org("Example", "Root"), [*CA, policies(P1), (mapping, False)]
    )
    path = [path[0], inter_cert]
    both = x509.PolicyConstraints(require_explicit_policy=0, inhibit_policy_mapping=None)
    inhibited = x509.PolicyConstraints(require_explicit_policy=0, inhibit_policy_mapping=0)
    # The outputs are in the terms of the issuer's domain: the leaf's P2 is the intermediate's P1.
    wants_p1 = PathInputs(user_initial_policy_set=frozenset({P1}), allow_unchecked_revocation=True)
    mapped = path_walk(path, custom_anchor(*CA, (both, False)), AT, wants_p1)
    assert mapped.valid, mapped.steps
    blocked = path_walk(path, custom_anchor(*CA, (inhibited, False)), AT, wants_p1)
    assert blocked.status == "invalid"
    assert "policy" in failure_of(blocked)


def test_an_inhibit_any_policy_extension_on_the_anchor_sets_initial_any_policy_inhibit():
    any_inter = (
        x509.CertificatePolicies([x509.PolicyInformation(x509.ObjectIdentifier(ANY), None)]),
        False,
    )
    path = policy_path(any_inter, policies(P1))
    explicit = x509.PolicyConstraints(require_explicit_policy=0, inhibit_policy_mapping=None)
    open_anchor = custom_anchor(*CA, (explicit, False))
    assert path_walk(path, open_anchor, AT, UNCHECKED).valid
    closed = custom_anchor(*CA, (explicit, False), (x509.InhibitAnyPolicy(5), False))
    refused = path_walk(path, closed, AT, UNCHECKED)
    assert refused.status == "invalid"
    assert "policy" in failure_of(refused)
    assert path_walk(path, closed, AT, OFF).valid


def test_the_certificate_policies_of_the_anchor_narrow_the_user_initial_policy_set():
    """RFC 5937 sec. 3.2: user-initial-policy-set is the intersection of the anchor's policies and
    the caller's, and the anchor's alone when the caller gave none."""
    both = (
        x509.CertificatePolicies(
            [
                x509.PolicyInformation(x509.ObjectIdentifier(P1), None),
                x509.PolicyInformation(x509.ObjectIdentifier(P2), None),
            ]
        ),
        False,
    )
    path = policy_path(both, both)
    anchor = custom_anchor(*CA, policies(P1))

    def constrained(result) -> set[str]:
        assert result.policy is not None
        return set(result.policy.user_constrained)

    assert constrained(path_walk(path, anchor, AT, UNCHECKED)) == {P1}
    assert constrained(path_walk(path, custom_anchor(*CA), AT, UNCHECKED)) == {P1, P2}
    narrowed = PathInputs(
        user_initial_policy_set=frozenset({P1, ANY + ".1"}), allow_unchecked_revocation=True
    )
    assert constrained(path_walk(path, anchor, AT, narrowed)) == {P1}
    disjoint = PathInputs(user_initial_policy_set=frozenset({P2}), allow_unchecked_revocation=True)
    assert constrained(path_walk(path, anchor, AT, disjoint)) == set()
    # An anchor that lists anyPolicy restricts nothing.
    anyp = custom_anchor(*CA, policies(ANY))
    assert constrained(path_walk(path, anyp, AT, UNCHECKED)) == {P1, P2}
    assert constrained(path_walk(path, anchor, AT, OFF)) == {P1, P2}


def test_a_path_length_constraint_on_the_anchor_bounds_the_path():
    """RFC 5937 sec. 3.2: max_path_length is set to the anchor's pathLenConstraint."""
    limited = [(x509.BasicConstraints(ca=True, path_length=0), True), (CA_USAGE, True)]
    anchor = custom_anchor(*limited)
    path = path_under("Example")  # leaf under one intermediate CA
    refused = path_walk(path, anchor, AT, UNCHECKED)
    assert refused.status == "invalid"
    assert "path length" in failure_of(refused)
    assert path_walk(path[:1], custom_anchor(*limited), AT, UNCHECKED).status == "invalid"  # no CA
    one = [(x509.BasicConstraints(ca=True, path_length=1), True), (CA_USAGE, True)]
    assert path_walk(path, custom_anchor(*one), AT, UNCHECKED).valid
    assert path_walk(path, anchor, AT, OFF).valid


def test_an_unrecognised_critical_extension_on_the_anchor_rejects_the_path():
    """RFC 5937 sec. 2: when constraints are enforced, "clients MUST reject certification paths
    containing a trust anchor with unrecognized critical extensions"; when not enforced they MAY
    accept them."""
    unknown = x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4.5.6"), b"\x05\x00")
    anchor = custom_anchor(*CA, (unknown, True))
    refused = path_walk(path_under("Example"), anchor, AT, UNCHECKED)
    assert refused.status == "invalid"
    assert "1.2.3.4.5.6" in failure_of(refused)
    assert path_walk(path_under("Example"), anchor, AT, OFF).valid
    quiet = x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4.5.6"), b"\x05\x00")
    assert path_walk(path_under("Example"), custom_anchor(*CA, (quiet, False)), AT, UNCHECKED).valid


def test_an_anchor_without_a_subject_name_fails_the_path_when_constraints_are_enforced():
    """RFC 5937 sec. 3.2, first step: "If no subject distinguished name is associated with the
    trust anchor, path validation fails.\""""
    empty = x509.Name([])
    anchor = custom_anchor(*CA, subject=empty)
    inter = certificate(org("Example", "CA"), empty, CA)
    leaf = certificate(org("Example", "Leaf"), org("Example", "CA"))
    refused = path_walk([leaf, inter], anchor, AT, UNCHECKED)
    assert refused.status == "invalid"
    assert "subject" in failure_of(refused)
    assert path_walk([leaf, inter], anchor, AT, OFF).valid
