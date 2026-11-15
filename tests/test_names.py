"""Name constraints: RFC 5280 sections 4.2.1.10, 6.1.3(b)-(c) and 6.1.4(g), with RFC 9549's changes."""

from __future__ import annotations

import ipaddress

import asn1core
import pytest
from builders import certificate, dn
from cryptography import x509
from cryptography.x509.name import _ASN1Type
from cryptography.x509.oid import NameOID

from pkix.errors import MalformedExtension, UnsupportedConstraint
from pkix.names import (
    GeneralName,
    NameConstraints,
    Subtree,
    check_certificate,
    constraint_holds,
    mailbox_comparison_form,
    mailbox_domain_form,
    mailboxes_equivalent,
    parse_name_constraints,
    parse_subject_alt_name,
)


def sub(kind: str, base, minimum: int = 0, maximum: int | None = None) -> Subtree:
    return Subtree(GeneralName(kind, base), minimum, maximum)


def permit(kind: str, *bases) -> NameConstraints:
    return NameConstraints(permitted={kind: tuple(sub(kind, b) for b in bases)})


def exclude(kind: str, *bases) -> NameConstraints:
    return NameConstraints(excluded={kind: tuple(sub(kind, b) for b in bases)})


def holds(kind: str, value, constraints: NameConstraints) -> bool:
    return constraint_holds(GeneralName(kind, value), constraints)


def ip(text: str, mask: str | None = None) -> bytes:
    base = ipaddress.ip_address(text).packed
    if mask is None:
        return base
    return base + ipaddress.ip_address(mask).packed


def test_a_name_form_with_no_constraint_is_acceptable():
    """Sec. 4.2.1.10: "Restrictions apply only when the specified name form is present"."""
    constraints = permit("dNSName", "example.com")
    assert holds("rfc822Name", "a@other.org", constraints)
    assert holds("iPAddress", ip("10.0.0.1"), constraints)


def test_dns_constraint_adds_zero_or_more_labels_on_the_left():
    """Sec. 4.2.1.10 DNS paragraph: www.host.example.com satisfies host.example.com, host1 does not."""
    constraints = permit("dNSName", "host.example.com")
    assert holds("dNSName", "host.example.com", constraints)
    assert holds("dNSName", "www.host.example.com", constraints)
    assert not holds("dNSName", "host1.example.com", constraints)
    assert not holds("dNSName", "xhost.example.com", constraints)


def test_dns_comparison_ignores_case_and_matches_whole_labels():
    """RFC 9549 sec. 2.3: a case-insensitive exact match on a label-by-label basis."""
    constraints = permit("dNSName", "Example.COM")
    assert holds("dNSName", "WWW.example.com", constraints)
    assert not holds("dNSName", "notexample.com", constraints)


def test_excluded_wins_over_permitted():
    """Sec. 4.2.1.10: an excluded match is invalid "regardless of" the permitted subtrees."""
    constraints = NameConstraints(
        permitted={"dNSName": (sub("dNSName", "example.com"),)},
        excluded={"dNSName": (sub("dNSName", "bad.example.com"),)},
    )
    assert holds("dNSName", "good.example.com", constraints)
    assert not holds("dNSName", "x.bad.example.com", constraints)


def test_a_permitted_set_that_intersected_to_nothing_permits_nothing():
    """Sec. 6.1.4(g)(1): the intersection of example.com and example.net is the empty set."""
    state = permit("dNSName", "example.com").restrict(permit("dNSName", "example.net"))
    assert state.permitted["dNSName"] == ()
    assert not holds("dNSName", "example.com", state)
    assert not holds("dNSName", "example.net", state)


def test_intersection_keeps_the_narrower_subtree():
    """Sec. 6.1.4(g)(1): the intersection of example.com and foo.example.com is foo.example.com."""
    state = permit("dNSName", "example.com").restrict(permit("dNSName", "foo.example.com"))
    assert [s.base.value for s in state.permitted["dNSName"]] == ["foo.example.com"]
    assert holds("dNSName", "a.foo.example.com", state)
    assert not holds("dNSName", "bar.example.com", state)


def test_a_name_type_the_new_extension_omits_is_unchanged():
    """Sec. 6.1.4(g)(1): "If permittedSubtrees does not include a particular name type, the
    permitted_subtrees state variable is unchanged for that name type"."""
    state = permit("dNSName", "example.com").restrict(permit("rfc822Name", "example.com"))
    assert holds("dNSName", "a.example.com", state)
    assert not holds("dNSName", "a.example.org", state)
    assert not holds("rfc822Name", "x@example.org", state)


def test_excluded_subtrees_are_a_union():
    """Sec. 6.1.4(g)(2): the union of example.com and example.net is both name spaces."""
    state = exclude("dNSName", "example.com").restrict(exclude("dNSName", "example.net"))
    assert not holds("dNSName", "a.example.com", state)
    assert not holds("dNSName", "a.example.net", state)
    assert holds("dNSName", "a.example.org", state)


def test_a_dotted_dns_constraint_needs_at_least_one_label():
    """Not in the DNS paragraph; read as the URI and mailbox paragraphs read a leading period."""
    constraints = permit("dNSName", ".example.com")
    assert holds("dNSName", "host.example.com", constraints)
    assert not holds("dNSName", "example.com", constraints)


def test_email_constraint_on_a_host_and_on_a_domain():
    """Sec. 4.2.1.10 mailbox paragraph, as RFC 9549 sec. 2.2 leaves it."""
    host = permit("rfc822Name", "example.com")
    assert holds("rfc822Name", "root@example.com", host)
    assert holds("rfc822Name", "root@EXAMPLE.com", host)
    assert not holds("rfc822Name", "root@sub.example.com", host)
    domain = permit("rfc822Name", ".example.com")
    assert holds("rfc822Name", "root@sub.example.com", domain)
    assert not holds("rfc822Name", "root@example.com", domain)


def test_a_mailbox_constraint_is_refused_because_rfc_9549_removed_it():
    with pytest.raises(UnsupportedConstraint, match="mailbox"):
        holds("rfc822Name", "root@example.com", permit("rfc822Name", "root@example.com"))


def test_an_email_name_without_a_host_is_malformed():
    with pytest.raises(MalformedExtension):
        holds("rfc822Name", "no-at-sign", permit("rfc822Name", "example.com"))


def test_uri_constraint_applies_to_the_host_part():
    """Sec. 4.2.1.10 URI paragraph: ".example.com" is satisfied by host.example.com, not example.com."""
    domain = permit("uniformResourceIdentifier", ".example.com")
    assert holds("uniformResourceIdentifier", "https://host.example.com:8443/p?q#f", domain)
    assert holds("uniformResourceIdentifier", "https://u:p@my.host.example.com/", domain)
    assert not holds("uniformResourceIdentifier", "https://example.com/", domain)
    host = permit("uniformResourceIdentifier", "host.example.com")
    assert holds("uniformResourceIdentifier", "ftp://HOST.example.com/x", host)
    assert not holds("uniformResourceIdentifier", "ftp://a.host.example.com/x", host)


@pytest.mark.parametrize(
    "uri",
    [
        "mailto:a@example.com",
        "https://192.0.2.1/",
        "https://[2001:db8::1]/",
        "urn:example:x",
        "/rel",
    ],
)
def test_a_uri_with_no_fqdn_host_is_rejected_under_a_uri_constraint(uri):
    """Sec. 4.2.1.10: no authority, or an IP address as the host, "the application MUST reject"."""
    constrained = permit("uniformResourceIdentifier", ".example.com")
    assert not holds("uniformResourceIdentifier", uri, constrained)
    # ... but only when a URI constraint exists: with none, the name form is unconstrained.
    assert holds("uniformResourceIdentifier", uri, permit("dNSName", "example.com"))


def test_ipv4_constraint_is_an_address_and_a_mask():
    """Sec. 4.2.1.10: 192.0.2.0/24 is C0 00 02 00 FF FF FF 00."""
    constraints = permit("iPAddress", ip("192.0.2.0", "255.255.255.0"))
    assert constraints.permitted["iPAddress"][0].base.value == bytes.fromhex("c0000200ffffff00")
    assert holds("iPAddress", ip("192.0.2.77"), constraints)
    assert not holds("iPAddress", ip("192.0.3.1"), constraints)
    # A different family is not in the subtree.
    assert not holds("iPAddress", ip("2001:db8::1"), constraints)


def test_ipv6_constraint_and_exclusion():
    constraints = NameConstraints(
        permitted={"iPAddress": (sub("iPAddress", ip("2001:db8::", "ffff:ffff::")),)},
        excluded={"iPAddress": (sub("iPAddress", ip("2001:db8:1::", "ffff:ffff:ffff::")),)},
    )
    assert holds("iPAddress", ip("2001:db8:2::1"), constraints)
    assert not holds("iPAddress", ip("2001:db8:1::1"), constraints)


def test_ip_intersection_keeps_the_narrower_network():
    state = permit("iPAddress", ip("10.0.0.0", "255.0.0.0")).restrict(
        permit("iPAddress", ip("10.1.0.0", "255.255.0.0"))
    )
    assert holds("iPAddress", ip("10.1.2.3"), state)
    assert not holds("iPAddress", ip("10.2.0.1"), state)


def test_directory_name_constraint_is_a_prefix_of_rdns():
    """Sec. 4.2.1.10 and sec. 7.1: the constraint's RDNs match the leading RDNs of the name."""
    base = certificate(dn("Org", "Unit"), dn("Issuer")).subject
    inside = certificate(dn("Org", "Unit", "leaf"), dn("I")).subject
    outside = certificate(dn("Other", "Unit"), dn("I")).subject
    constraints = permit("directoryName", base)
    assert holds("directoryName", inside, constraints)
    assert holds("directoryName", base, constraints)
    assert not holds("directoryName", outside, constraints)


def test_a_constraint_on_an_unevaluated_form_is_refused_not_guessed():
    """Sec. 4.2.1.10: "MUST either process the constraint or reject the certificate"."""
    constraints = permit("otherName", b"\xa0\x00")
    with pytest.raises(UnsupportedConstraint, match="otherName"):
        holds("otherName", b"\xa0\x00", constraints)


def test_a_nonzero_minimum_or_a_maximum_is_refused():
    """Sec. 4.2.1.10: "the minimum MUST be zero, and maximum MUST be absent"; otherwise process or reject."""
    for subtree in (
        sub("dNSName", "example.com", minimum=1),
        sub("dNSName", "example.com", maximum=2),
    ):
        with pytest.raises(UnsupportedConstraint, match="minimum"):
            holds("dNSName", "a.example.com", NameConstraints(permitted={"dNSName": (subtree,)}))


def test_the_issuance_exception_skips_the_comparison():
    """Sec. 6.1.3(b): a self-issued certificate that is not the last "skip this step"."""
    constraints = permit("dNSName", "example.com")
    name = GeneralName("dNSName", "evil.example.org")
    assert constraint_holds(name, constraints, at_issuance=True)
    assert not constraint_holds(name, constraints)


# --- decoding and whole-certificate checks, against certificates minted by cryptography ----------


def test_name_constraints_decode_matches_what_cryptography_minted():
    cert = certificate(
        dn("ca"),
        dn("root"),
        [
            (
                x509.NameConstraints(
                    [
                        x509.DNSName("example.com"),
                        x509.IPAddress(ipaddress.ip_network("192.0.2.0/24")),
                        x509.RFC822Name("example.org"),
                    ],
                    [x509.UniformResourceIdentifier(".bad.example.com")],
                ),
                True,
            )
        ],
    )
    parsed = parse_name_constraints(cert.extension("2.5.29.30"))
    assert parsed is not None
    assert parsed.permitted["dNSName"][0].base.value == "example.com"
    assert parsed.permitted["iPAddress"][0].base.value == bytes.fromhex("c0000200ffffff00")
    assert parsed.excluded["uniformResourceIdentifier"][0].base.value == ".bad.example.com"
    assert parse_name_constraints(None) is None


def test_an_empty_name_constraints_sequence_is_malformed():
    """Sec. 4.2.1.10: "Conforming CAs MUST NOT issue certificates where name constraints is an
    empty sequence"."""
    ext = asn1core.Extension((2, 5, 29, 30), True, b"\x30\x00", b"")
    with pytest.raises(MalformedExtension, match="empty"):
        parse_name_constraints(ext)


def test_subject_alt_name_decodes_every_form_the_check_uses():
    cert = certificate(
        dn("leaf"),
        dn("ca"),
        [
            (
                x509.SubjectAlternativeName(
                    [
                        x509.DNSName("a.example.com"),
                        x509.RFC822Name("u@example.com"),
                        x509.IPAddress(ipaddress.ip_address("192.0.2.9")),
                        x509.UniformResourceIdentifier("https://a.example.com/"),
                        x509.DirectoryName(dn("x")),
                    ]
                ),
                False,
            )
        ],
    )
    names = parse_subject_alt_name(cert.extension("2.5.29.17"))
    assert names is not None
    assert [n.kind for n in names] == [
        "dNSName",
        "rfc822Name",
        "iPAddress",
        "uniformResourceIdentifier",
        "directoryName",
    ]
    assert names[2].value == bytes([192, 0, 2, 9])


def _alt(*names: x509.GeneralName) -> tuple[x509.ExtensionType, bool]:
    return x509.SubjectAlternativeName(list(names)), False


def _mailbox_san(value: str, *, type_id: str = "1.3.6.1.5.5.7.8.9") -> x509.GeneralName:
    """An otherName holding a UTF8String, as RFC 9598 sec. 3 encodes SmtpUTF8Mailbox."""
    text = value.encode()
    assert len(text) < 128
    return x509.OtherName(x509.ObjectIdentifier(type_id), bytes([0x0C, len(text)]) + text)


def test_an_smtp_utf8_mailbox_is_read_and_compared_under_the_rfc822_constraints():
    """Row `names.smtp_utf8_mailbox`: RFC 9598 sec. 3 (the otherName) and sec. 6 (the constraint)."""
    cert = certificate(
        dn("leaf"),
        dn("ca"),
        [_alt(_mailbox_san("学生@elementary.school.example.com"))],
    )
    (name,) = parse_subject_alt_name(cert.extension("2.5.29.17")) or ()
    assert (name.kind, name.value) == ("SmtpUTF8Mailbox", "学生@elementary.school.example.com")
    # Figure 1 of RFC 9598: one rfc822Name constraint covers both forms of the address.
    host = permit("rfc822Name", "elementary.school.example.com")
    assert check_certificate(cert, host, final=True) == ()
    assert [
        v.reason for v in check_certificate(cert, permit("rfc822Name", "example.org"), final=True)
    ] == ["not_permitted"]
    assert [
        v.reason
        for v in check_certificate(cert, exclude("rfc822Name", ".school.example.com"), final=True)
    ] == ["excluded"]
    # Figure 1 (2): the domain is an A-label, compared octet for octet after lowercasing.
    assert holds(
        "SmtpUTF8Mailbox",
        "医生@XN--PSS25C.example.com",
        permit("rfc822Name", "xn--pss25c.example.com"),
    )
    # A dNSName constraint says nothing about a mailbox.
    assert holds("SmtpUTF8Mailbox", "学@a.example.com", permit("dNSName", "other.example"))
    # A mailbox constraint is still refused (RFC 9549 sec. 2.2), whichever form meets it.
    with pytest.raises(UnsupportedConstraint, match="mailbox"):
        holds("SmtpUTF8Mailbox", "学@a.example.com", permit("rfc822Name", "学@a.example.com"))


def test_a_malformed_smtp_utf8_mailbox_is_refused_and_another_other_name_stays_opaque():
    def read(*names: x509.GeneralName):
        cert = certificate(dn("leaf"), dn("ca"), [_alt(*names)])
        return parse_subject_alt_name(cert.extension("2.5.29.17"))

    for bad in (
        "﻿学@a.example.com",  # a byte order mark (sec. 3)
        "学@例え.example.com",  # a U-label domain (sec. 3)
        "学",  # no domain
        "@a.example.com",  # no local part
    ):
        with pytest.raises(MalformedExtension):
            read(_mailbox_san(bad))
    other = read(_mailbox_san("x@y", type_id="1.3.6.1.4.1.99999.1"))
    assert other is not None
    assert other[0].kind == "otherName"
    # The type-id is the only thing that makes it a mailbox: an unconstrained other form is fine.
    assert holds("otherName", b"", NameConstraints())


def test_mailbox_domain_u_labels_become_a_labels_as_rfc_9598_section_5_sets_up():
    """Row `names.idn_email`: RFC 9598 sec. 5 steps 1 and 2 and RFC 9549 sec. 2.5 ("MUST convert all
    U-labels to A-labels"). The A-label of the two-character label in Figure 1 (2) is `xn--pss25c`."""
    assert mailbox_domain_form("大学.example.com") == "xn--pss25c.example.com"
    assert mailbox_domain_form("XN--PSS25C.Example.COM") == "xn--pss25c.example.com"
    assert mailbox_domain_form("Example.COM") == "example.com"
    # A constraint base keeps its leading period (RFC 5280 sec. 4.2.1.10).
    assert mailbox_domain_form(".大学.example.com") == ".xn--pss25c.example.com"
    assert mailbox_comparison_form("学生@大学.Example.com") == "学生@xn--pss25c.example.com"


def test_mailbox_local_parts_are_compared_octet_for_octet():
    """RFC 9598 sec. 5: the local part is never case folded or normalised, so a decomposed form of the
    same letter is a different mailbox; an SmtpUTF8Mailbox and an rfc822Name never match."""
    assert mailboxes_equivalent("学生@大学.example.com", "学生@xn--pss25c.example.com")
    assert mailboxes_equivalent("a@EXAMPLE.com", "a@example.com")
    assert not mailboxes_equivalent("A@example.com", "a@example.com")
    assert not mailboxes_equivalent("é@example.com", "é@example.com")
    assert not mailboxes_equivalent("学生@example.com", "xue@example.com")
    for bad in ("no-at-sign", "@example.com", "a@"):
        with pytest.raises(MalformedExtension):
            mailbox_comparison_form(bad)


def test_an_email_domain_that_is_not_idna2008_is_refused_not_compared():
    """RFC 9598 sec. 4: email domains "MUST conform to IDNA2008 ... and avoid any mappings", so an
    uppercase U-label (which only a mapping would fix), a fake A-label and an A-label of ASCII are
    refused rather than matched by luck."""
    for bad in (
        "Müller.example.com",  # uppercase U-label: IDNA 2008 has no mapping
        "xn--a.example.com",  # not a Punycode string for any label
        "xn--example.com",  # decodes to a label with no non-ASCII character
        "例‍.example.com",  # ZERO WIDTH JOINER with no rule that accepts it
        "大学..example.com",  # an empty label
    ):
        with pytest.raises(MalformedExtension):
            mailbox_domain_form(bad)


def test_an_all_ascii_email_domain_is_left_alone_apart_from_case():
    """Only a domain with a U-label or an `xn--` label goes through IDNA; the legacy forms an rfc822Name
    constraint may hold (an underscore, a reserved-looking label) are compared as they were."""
    assert mailbox_domain_form("mail_gw.Example.com") == "mail_gw.example.com"
    assert mailbox_domain_form("ab--cd.Example.com") == "ab--cd.example.com"


def test_an_rfc822_name_constraint_compares_through_the_a_label_form():
    """RFC 9598 sec. 6: both the name and the constraint go through the sec. 5 setup, then the RFC 5280
    sec. 4.2.1.10 host and domain comparison applies octet for octet."""
    host = permit("rfc822Name", "xn--pss25c.example.com")
    assert holds("rfc822Name", "student@xn--pss25c.example.com", host)
    assert holds("SmtpUTF8Mailbox", "医生@XN--PSS25C.EXAMPLE.COM", host)
    assert not holds("rfc822Name", "student@pss25c.example.com", host)
    domain = permit("rfc822Name", ".xn--pss25c.example.com")
    assert holds("rfc822Name", "s@mail.xn--pss25c.example.com", domain)
    assert not holds("rfc822Name", "s@xn--pss25c.example.com", domain)  # the bare host is excluded
    # A name or a constraint that is not a valid A-label is a malformed extension, not a quiet miss.
    with pytest.raises(MalformedExtension):
        holds("rfc822Name", "s@xn--a.example.com", host)
    with pytest.raises(MalformedExtension):
        holds("rfc822Name", "s@xn--pss25c.example.com", permit("rfc822Name", "xn--a.example.com"))


def test_check_certificate_checks_subject_and_every_alternative_name():
    constraints = permit("dNSName", "example.com")
    ok = certificate(dn("leaf"), dn("ca"), [_alt(x509.DNSName("a.example.com"))])
    bad = certificate(
        dn("leaf"),
        dn("ca"),
        [_alt(x509.DNSName("a.example.com"), x509.DNSName("b.example.org"))],
    )
    assert check_certificate(ok, constraints, final=True) == ()
    violations = check_certificate(bad, constraints, final=True)
    assert [(v.name.value, v.reason) for v in violations] == [("b.example.org", "not_permitted")]
    excluded = check_certificate(ok, exclude("dNSName", "example.com"), final=True)
    assert [v.reason for v in excluded] == ["excluded"]


def test_a_subject_directory_name_is_checked_and_an_empty_one_is_not():
    """Sec. 4.2.1.10: directoryName constraints apply to the subject "when the certificate includes
    a non-empty subject field"."""
    base = certificate(dn("Org"), dn("r")).subject
    constraints = permit("directoryName", base)
    assert check_certificate(certificate(dn("Org", "x"), dn("ca")), constraints, final=True) == ()
    violations = check_certificate(certificate(dn("Elsewhere"), dn("ca")), constraints, final=True)
    assert [v.reason for v in violations] == ["not_permitted"]
    empty = certificate(
        x509.Name([]),
        dn("ca"),
        [(x509.SubjectAlternativeName([x509.DNSName("a.example.com")]), True)],
    )
    assert check_certificate(empty, constraints, final=True) == ()


def test_self_issued_certificates_are_exempt_unless_final():
    """Sec. 6.1.3(b)/(c) and 4.2.1.10: "unless the certificate is the final certificate in the path"."""
    constraints = permit("dNSName", "example.com")
    name = dn("same")
    self_issued = certificate(name, name, [_alt(x509.DNSName("evil.example.org"))])
    assert check_certificate(self_issued, constraints, final=False) == ()
    assert len(check_certificate(self_issued, constraints, final=True)) == 1


def test_email_in_the_subject_is_constrained_when_there_is_no_alt_name():
    """Sec. 4.2.1.10: with rfc822Name constraints and no subjectAltName, the constraint "MUST be
    applied to the attribute of type emailAddress in the subject distinguished name"."""
    constraints = permit("rfc822Name", "example.com")
    inside = certificate(dn("u", email="u@example.com"), dn("ca"))
    outside = certificate(dn("u", email="u@example.org"), dn("ca"))
    assert check_certificate(inside, constraints, final=True) == ()
    assert [v.name.value for v in check_certificate(outside, constraints, final=True)] == [
        "u@example.org"
    ]
    with_alt = certificate(
        dn("u", email="u@example.org"), dn("ca"), [_alt(x509.DNSName("a.example.com"))]
    )
    assert check_certificate(with_alt, constraints, final=True) == ()


# --- review B findings 3 and 4 (ROADMAP rows `names.smtp_utf8_base` and `names.malformed_refused`) ---


def _constraint_certificate(
    *,
    permitted: list[x509.GeneralName] | None = None,
    excluded: list[x509.GeneralName] | None = None,
):
    return certificate(
        dn("ca"),
        dn("root"),
        [(x509.NameConstraints(permitted, excluded), True)],
    )


def test_a_constraint_whose_base_is_an_smtp_utf8_mailbox_is_filed_under_rfc822_name():
    """RFC 9598 sec. 6 applies the rfc822Name constraints to SmtpUTF8Mailbox, and a base written as
    that otherName used to be stored under "SmtpUTF8Mailbox", a key no name is ever looked up by,
    so a critical constraint silently constrained nothing."""
    ca = _constraint_certificate(permitted=[_mailbox_san("x@only.example")])
    parsed = parse_name_constraints(ca.extension("2.5.29.30"))
    assert parsed is not None
    assert list(parsed.permitted) == ["rfc822Name"]
    excluded = _constraint_certificate(excluded=[_mailbox_san("x@evil.example")])
    parsed_excluded = parse_name_constraints(excluded.extension("2.5.29.30"))
    assert parsed_excluded is not None
    assert list(parsed_excluded.excluded) == ["rfc822Name"]


@pytest.mark.parametrize(
    "san",
    [_mailbox_san("u@evil.example"), x509.RFC822Name("u@evil.example")],
    ids=["SmtpUTF8Mailbox", "rfc822Name"],
)
def test_such_a_constraint_is_applied_to_both_forms_and_a_mailbox_base_is_unsupported(san):
    """The base carries a local part, which RFC 9549 sec. 2.2 removed from rfc822Name constraints,
    so the answer for a name of either form is the same refusal and never a pass."""
    ca = _constraint_certificate(permitted=[_mailbox_san("x@only.example")])
    constraints = parse_name_constraints(ca.extension("2.5.29.30"))
    assert constraints is not None
    leaf = certificate(dn("leaf"), dn("ca"), [_alt(san)])
    with pytest.raises(UnsupportedConstraint, match="mailbox"):
        check_certificate(leaf, constraints, final=True)


@pytest.mark.parametrize("name", ["www.example.com.", "example.com.", "www.example.com.."])
def test_a_dns_name_with_a_trailing_dot_is_refused_under_a_dns_constraint(name):
    """A trailing dot is not preferred name syntax (RFC 5280 sec. 4.2.1.6), and a textual
    comparison let `www.example.com.` through an exclusion of `example.com`."""
    with pytest.raises(MalformedExtension, match="trailing"):
        holds("dNSName", name, exclude("dNSName", "example.com"))
    with pytest.raises(MalformedExtension, match="trailing"):
        holds("dNSName", name, permit("dNSName", "example.com"))
    leaf = certificate(dn("leaf"), dn("ca"), [_alt(x509.DNSName(name))])
    with pytest.raises(MalformedExtension):
        check_certificate(leaf, exclude("dNSName", "example.com"), final=True)


@pytest.mark.parametrize(
    "name", ["www.example.com ", "www.example.com\t", "www.example.com\x00", "www.example\\.com"]
)
def test_a_dns_name_with_a_space_or_control_character_is_refused_under_a_dns_constraint(name):
    """The same text-comparison escape as the trailing dot: `www.example.com ` is not within
    `example.com` as text, and no resolver would take it for anything else."""
    with pytest.raises(MalformedExtension):
        holds("dNSName", name, exclude("dNSName", "example.com"))
    with pytest.raises(MalformedExtension):
        holds("dNSName", name, permit("dNSName", "example.com"))


@pytest.mark.parametrize("kind", ["rfc822Name", "SmtpUTF8Mailbox"])
@pytest.mark.parametrize(
    "host",
    [
        "example.com.",
        "www.example.com.",
        ".example.com",
        "www..example.com",
        "example.com ",
        "ex ample.com",
        "example.com\t",
        "example\\.com",
    ],
)
def test_a_mailbox_host_that_is_not_a_clean_domain_is_refused_under_an_email_constraint(kind, host):
    """RFC 5280 sec. 4.2.1.10 compares the host of the mailbox; a trailing dot, an empty label or a
    space is not a domain (RFC 5321 sec. 4.1.2), and text comparison let `bob@example.com.` through
    an exclusion of `example.com` and `bob@www.example.com.` through one of `.example.com`."""
    local = "bob" if kind == "rfc822Name" else "böb"
    name = f"{local}@{host}"
    for constraints in (
        exclude("rfc822Name", "example.com"),
        exclude("rfc822Name", ".example.com"),
        permit("rfc822Name", "example.com"),
    ):
        with pytest.raises(MalformedExtension):
            holds(kind, name, constraints)


def test_a_dns_constraint_base_with_a_trailing_dot_is_refused_when_parsed():
    ca = _constraint_certificate(excluded=[x509.DNSName("example.com.")])
    with pytest.raises(MalformedExtension, match="trailing"):
        parse_name_constraints(ca.extension("2.5.29.30"))


@pytest.mark.parametrize(
    "uri",
    [
        r"http://evil.com\@ok.example.net/x",
        r"http://ok.example.net\evil.com/",
        "http://a b.example/",
    ],
)
def test_a_uri_with_a_backslash_or_a_space_is_refused_under_a_uri_constraint(uri):
    """RFC 3986 forbids the backslash, and a parser that reads it as a path separator takes
    `evil.com` for the host where pkix took the text after the last `@`."""
    with pytest.raises(MalformedExtension, match="URI"):
        holds("uniformResourceIdentifier", uri, exclude("uniformResourceIdentifier", "evil.com"))
    with pytest.raises(MalformedExtension, match="URI"):
        holds(
            "uniformResourceIdentifier", uri, permit("uniformResourceIdentifier", "ok.example.net")
        )
    leaf = certificate(dn("leaf"), dn("ca"), [_alt(x509.UniformResourceIdentifier(uri))])
    with pytest.raises(MalformedExtension):
        check_certificate(leaf, exclude("uniformResourceIdentifier", "evil.com"), final=True)


def test_well_formed_neighbours_of_the_refused_names_are_still_compared():
    excluded = exclude("dNSName", "example.com")
    assert not holds("dNSName", "www.example.com", excluded)
    assert holds("dNSName", "www.example.org", excluded)
    uri = exclude("uniformResourceIdentifier", "evil.com")
    assert not holds("uniformResourceIdentifier", "http://evil.com/x", uri)
    assert holds("uniformResourceIdentifier", "http://ok.example.net/x?q=a%5Cb", uri)


# --- domainComponent (RFC 9549 sec. 2.4) ---------------------------------------------------------


def _dc(*labels: str) -> asn1core.Name:
    """A Name of domainComponent attributes, most general first, as a certificate subject carries it.

    An ASCII label is an IA5String, the type RFC 9549 sec. 2.4 gives the attribute; a non-ASCII one
    has no IA5String spelling and is minted as a UTF8String, the only way such a value arrives.
    """
    attributes = [
        x509.NameAttribute(
            NameOID.DOMAIN_COMPONENT,
            label,
            _type=_ASN1Type.IA5String if label.isascii() else _ASN1Type.UTF8String,
        )
        for label in labels
    ]
    return certificate(x509.Name(attributes), dn("ca")).subject


def test_domain_component_u_labels_become_a_labels():
    """RFC 9549 sec. 2.4: "Each domainComponent attribute represents a single label", and an IDN label
    is represented by converting "all U-labels to A-labels"; so a U-label DC and its A-label are one name
    under a directoryName constraint, in either direction and in the excluded subtrees too."""
    a_label = _dc("com", "xn--bcher-kva")
    u_label = _dc("com", "bücher")
    assert holds("directoryName", _dc("com", "bücher", "www"), permit("directoryName", a_label))
    assert holds(
        "directoryName", _dc("com", "xn--bcher-kva", "www"), permit("directoryName", u_label)
    )
    assert not holds("directoryName", _dc("com", "bücher"), exclude("directoryName", a_label))
    other = permit("directoryName", _dc("com", "xn--bcher-kvb"))
    assert not holds("directoryName", _dc("com", "bücher"), other)


def test_a_u_label_domain_component_subject_is_constrained_through_its_a_label():
    """Sec. 4.2.1.10 applies directoryName constraints to the subject; the U-label subject that an
    A-label exclusion names is reported excluded, and one that a permitted A-label names passes."""
    leaf = certificate(
        x509.Name(
            [
                x509.NameAttribute(NameOID.DOMAIN_COMPONENT, "com"),
                x509.NameAttribute(NameOID.DOMAIN_COMPONENT, "bücher", _type=_ASN1Type.UTF8String),
                x509.NameAttribute(NameOID.COMMON_NAME, "leaf"),
            ]
        ),
        dn("ca"),
    )
    a_label = _dc("com", "xn--bcher-kva")
    excluded = check_certificate(leaf, exclude("directoryName", a_label), final=True)
    assert [v.reason for v in excluded] == ["excluded"]
    assert check_certificate(leaf, permit("directoryName", a_label), final=True) == ()


def test_permitted_domain_component_subtrees_intersect_through_the_a_label():
    """Sec. 6.1.4(g): a later permitted subtree spelled with the U-label lies inside an earlier one
    spelled with the A-label, so the intersection keeps it."""
    state = permit("directoryName", _dc("com", "xn--bcher-kva")).restrict(
        permit("directoryName", _dc("com", "bücher", "shop"))
    )
    assert holds("directoryName", _dc("com", "xn--bcher-kva", "shop", "x"), state)
    assert not holds("directoryName", _dc("com", "xn--bcher-kva", "other"), state)


@pytest.mark.parametrize(
    "value",
    [
        "bücher.example",  # two labels in one attribute
        "Bücher",  # an uppercase letter is DISALLOWED in IDNA 2008, which has no mapping
        "例。テスト",  # U+3002 IDEOGRAPHIC FULL STOP is DISALLOWED
    ],
)
def test_a_non_ascii_domain_component_that_is_not_one_u_label_is_refused(value):
    """RFC 9549 sec. 2.4 leaves the relying party's handling open; pkix's decision is that a non-ASCII
    DC with no A-label to compare is refused, on either side of the comparison, not compared as text."""
    a_label = _dc("com", "xn--bcher-kva")
    bad = _dc("com", value)
    with pytest.raises(MalformedExtension, match="domainComponent"):
        holds("directoryName", bad, permit("directoryName", a_label))
    with pytest.raises(MalformedExtension, match="domainComponent"):
        holds("directoryName", a_label, permit("directoryName", bad))


def test_ascii_domain_components_compare_as_asn1core_compares_them():
    """An all-ASCII DC is not touched: case-insensitive (RFC 5280 sec. 7.3, kept by RFC 9549), an
    `xn--` label not re-validated, and a dotted ASCII value compared as text, not refused."""
    example = permit("directoryName", _dc("com", "example"))
    assert holds("directoryName", _dc("COM", "Example", "www"), example)
    assert not holds("directoryName", _dc("com", "example2"), example)
    assert not holds("directoryName", _dc("example.com"), example)
    a_label = permit("directoryName", _dc("com", "xn--bcher-kva"))
    assert holds("directoryName", _dc("com", "XN--BCHER-KVA"), a_label)
    dotted = permit("directoryName", _dc("example.com"))
    assert holds("directoryName", _dc("example.com"), dotted)


def test_domain_components_compare_by_a_case_insensitive_exact_match():
    """RFC 5280 sec. 7.3 para. 2 (kept by RFC 9549): "a case-insensitive exact match when comparing
    domainComponent attributes", which asn1core applies since dk.name-dc-compare (asn1core 1ab3eb8).
    So case never matters, and, unlike RFC 4518 StringPrep, inner spaces are not folded; chaining
    (`names_equal`) and constraints (`within`) agree."""
    assert asn1core.names_equal(_dc("COM", "Example"), _dc("com", "example"))
    assert not asn1core.names_equal(_dc("com", "ex  ample"), _dc("com", "ex ample"))
    assert hash(_dc("COM", "Example")) == hash(_dc("com", "example"))
    spaced = permit("directoryName", _dc("com", "ex  ample"))
    assert not holds("directoryName", _dc("com", "ex ample"), spaced)


def test_domain_component_form_converts_one_u_label_and_refuses_everything_else():
    """`names._domain_component_form`, branch by branch: ASCII untouched, one U-label to its A-label,
    and each refusal with the reason that is its own (RFC 9549 sec. 2.4 "represents a single label";
    no A-label without IDNA 2008)."""
    from pkix.names import _domain_component_form

    assert _domain_component_form("Example") == "Example"
    assert _domain_component_form("xn--bcher-kva") == "xn--bcher-kva"
    assert _domain_component_form("bücher") == "xn--bcher-kva"
    with pytest.raises(MalformedExtension, match="more than one label"):
        _domain_component_form("bücher.example")
    with pytest.raises(MalformedExtension, match="not an IDNA 2008 U-label"):
        _domain_component_form("Bücher")
    with pytest.raises(MalformedExtension, match="not an IDNA 2008 U-label"):
        _domain_component_form("例。テスト")
