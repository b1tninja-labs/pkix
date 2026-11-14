"""Service identity: RFC 9525 sections 2, 3, 4.2, 6.1.2, 6.2 to 6.4 and 7.1 to 7.4.

RFC 9525 (obsoletes RFC 6125) has no table of vectors; its examples are the ones read here: the example
certificates of section 4.2, the reference identifiers of section 6.1.2 and the wildcard examples of
sections 6.3 and 7.1. Read 2026-11-13 from the rfclib mirror (the MCP server was not connected). Its one
erratum on file, 8173 (Held for Document Update, editorial), says the SIP rejection example of section 6.1.2
follows the "fourth" example and not the "third"; it concerns a URI-ID (row `identity.srv_uri`, matched
since 2026-11-14) and changes no rule here.
"""

from __future__ import annotations

import ipaddress

import asn1core
import pytest
from builders import certificate, dn
from cryptography import x509

import pkix
from pkix.errors import InvalidReferenceIdentifier, MalformedCertificate, PkixError
from pkix.identity import (
    ID_ON_DNS_SRV,
    ReferenceIdentifier,
    dns_id_matches,
    matches_service_identity,
    reference_identifier,
    srv_reference_identifier,
    uri_reference_identifier,
    verify_reference_identifiers,
    verify_service_identity,
)
from pkix.names import GeneralName


def cert(*entries: x509.GeneralName, cn: str | None = "ignored.example", critical: bool = False):
    extensions = [(x509.SubjectAlternativeName(list(entries)), critical)] if entries else []
    subject = dn(cn) if cn is not None else x509.Name([])
    return certificate(subject, dn("Issuer"), extensions)


def dns(*names: str):
    return cert(*(x509.DNSName(n) for n in names))


def ip(*addresses: str):
    return cert(*(x509.IPAddress(ipaddress.ip_address(a)) for a in addresses))


# --- the examples of RFC 9525 -------------------------------------------------------------------


def test_the_simple_website_of_section_4_2_matches_its_dns_id() -> None:
    c = dns("www.bigcompany.example")
    assert matches_service_identity(c, "www.bigcompany.example")
    # Section 6.1.2 example 1: web.bigcompany.example "would be rejected because the DNS domain name portion
    # does not match www.bigcompany.example".
    assert not matches_service_identity(dns("web.bigcompany.example"), "www.bigcompany.example")


def test_the_ip_id_examples_of_sections_4_2_and_6_1_2() -> None:
    assert matches_service_identity(ip("2001:db8::5c"), "2001:db8::5c")
    assert matches_service_identity(ip("192.0.2.107"), "192.0.2.107")
    assert matches_service_identity(ip("2001:db8::abcd"), "2001:db8::abcd")
    # section 6.1.2 example 2 writes the IPv6 reference as <https://[2001:db8::abcd]>
    assert matches_service_identity(ip("2001:db8::abcd"), "[2001:db8::abcd]")
    assert not matches_service_identity(ip("192.0.2.108"), "192.0.2.107")


def test_the_imap_example_of_section_4_2_has_two_dns_ids() -> None:
    c = dns("isp.example", "mail.isp.example")
    assert matches_service_identity(c, "isp.example")
    assert matches_service_identity(c, "mail.isp.example")
    assert not matches_service_identity(c, "imap.isp.example")


def test_the_dns_id_is_compared_as_lowercase_ascii_label_by_label() -> None:
    """Section 6.3: "WWW.BigCompany.Example would be lower-cased to www.bigcompany.example"."""
    assert matches_service_identity(dns("www.bigcompany.example"), "WWW.BigCompany.Example")
    assert matches_service_identity(dns("WWW.BIGCOMPANY.EXAMPLE"), "www.bigcompany.example")
    assert not matches_service_identity(dns("www.bigcompany.example"), "www.bigcompany.exampl")
    assert not matches_service_identity(dns("bigcompany.example"), "www.bigcompany.example")


# --- wildcards (section 6.3, section 7.1) ------------------------------------------------------


def test_a_wildcard_is_the_whole_left_most_label_and_matches_one_label() -> None:
    c = dns("*.bigcompany.example")
    assert matches_service_identity(c, "www.bigcompany.example")
    assert matches_service_identity(c, "web.bigcompany.example")
    # "A wildcard in a presented identifier can only match one label in a reference identifier."
    assert not matches_service_identity(c, "bigcompany.example")
    assert not matches_service_identity(c, "a.www.bigcompany.example")


def test_two_wildcards_make_the_presented_identifier_invalid_and_ignored() -> None:
    """Section 7.1: "*.bigcompany.example but not *.*.bigcompany.example"; invalid means "MUST be ignored"."""
    c = dns("*.*.bigcompany.example")
    assert not matches_service_identity(c, "a.b.bigcompany.example")
    result = verify_service_identity(c, "a.b.bigcompany.example")
    assert [i.value for i in result.ignored] == ["*.*.bigcompany.example"]
    assert "more than one wildcard" in result.ignored[0].reason


@pytest.mark.parametrize(
    "presented",
    [
        "w*.bigcompany.example",  # RFC 6125 allowed partial labels; RFC 9525 Appendix A removed them
        "*w.bigcompany.example",
        "w*w.bigcompany.example",
        "www.*.example",
        "www.bigcompany.*",
    ],
)
def test_a_wildcard_that_is_not_the_complete_left_most_label_is_ignored(presented: str) -> None:
    result = verify_service_identity(dns(presented), "www.bigcompany.example")
    assert not result.matched
    assert [i.value for i in result.ignored] == [presented]


def test_a_lone_wildcard_and_an_empty_label_never_match() -> None:
    assert not matches_service_identity(dns("*"), "host")
    assert not matches_service_identity(dns("*."), "host")
    assert not matches_service_identity(dns("*.example."), "a.example")


def test_the_suffix_floor_is_a_caller_choice_because_the_document_leaves_public_suffixes_out() -> (
    None
):
    """Section 7.1: protection against a wildcard identifying a public suffix is out of scope."""
    c = dns("*.com")
    assert matches_service_identity(c, "example.com")
    assert not matches_service_identity(c, "example.com", min_suffix_labels=2)
    assert matches_service_identity(dns("*.example.com"), "a.example.com", min_suffix_labels=2)


def test_a_technology_may_disallow_wildcards() -> None:
    """Section 3: "A technology MAY disallow the use of the wildcard character in presented identifiers"."""
    c = dns("*.bigcompany.example", "exact.bigcompany.example")
    assert not matches_service_identity(c, "www.bigcompany.example", wildcards=False)
    assert matches_service_identity(c, "exact.bigcompany.example", wildcards=False)
    assert not dns_id_matches("*.bigcompany.example", "www.bigcompany.example", wildcards=False)
    assert dns_id_matches("*.bigcompany.example", "www.bigcompany.example")


def test_a_wildcard_stands_for_an_a_label_too() -> None:
    assert matches_service_identity(dns("*.example"), "xn--bcher-kva.example")


# --- no Common Name fallback (section 2) ---------------------------------------------------------


def test_the_common_name_is_never_used() -> None:
    """Section 2: "The Common Name RDN MUST NOT be used to identify a service"."""
    c = cert(cn="www.bigcompany.example")  # no subjectAltName at all
    result = verify_service_identity(c, "www.bigcompany.example")
    assert not result.matched
    assert "no subjectAltName" in result.reason


def test_a_subject_alt_name_without_the_host_is_not_rescued_by_the_common_name() -> None:
    c = cert(x509.DNSName("other.example"), cn="www.bigcompany.example")
    assert not matches_service_identity(c, "www.bigcompany.example")
    assert matches_service_identity(c, "other.example")


def test_other_name_forms_do_not_present_a_service_identity() -> None:
    """Only DNS-ID and IP-ID are matched; an rfc822Name or URI spelling the host proves nothing here."""
    c = cert(
        x509.RFC822Name("admin@www.bigcompany.example"),
        x509.UniformResourceIdentifier("https://www.bigcompany.example/"),
        x509.DirectoryName(dn("www.bigcompany.example")),
    )
    assert not matches_service_identity(c, "www.bigcompany.example")


# --- IP addresses (sections 6.2, 6.4 and 7.4) -----------------------------------------------------


def test_an_ip_reference_matches_only_an_ip_address_entry() -> None:
    """Section 7.4: classify an identifier once; a dNSName spelling the digits is not an IP-ID."""
    assert not matches_service_identity(dns("192.0.2.107"), "192.0.2.107")
    assert not matches_service_identity(dns("2001:db8::abcd"), "2001:db8::abcd")
    assert reference_identifier("192.0.2.107").kind == "IP-ID"


def test_a_dns_reference_never_matches_an_ip_address_entry() -> None:
    assert not matches_service_identity(ip("192.0.2.107"), "www.bigcompany.example")


def test_ip_matching_is_octet_for_octet_with_no_network_matching() -> None:
    """Section 6.2: "no partial (e.g., network-level) matching"; section 6.4: octet-for-octet."""
    assert not matches_service_identity(ip("192.0.2.0"), "192.0.2.107")
    # a four-octet entry and a sixteen-octet IPv4-mapped reference do not share octets
    assert not matches_service_identity(ip("192.0.2.107"), "::ffff:192.0.2.107")
    assert matches_service_identity(ip("::ffff:192.0.2.107"), "::ffff:192.0.2.107")
    assert matches_service_identity(ip("2001:db8::abcd"), "2001:0db8:0:0:0:0:0:abcd")


def test_a_name_constraint_shaped_ip_entry_is_not_an_identifier() -> None:
    """An eight-octet iPAddress (address and mask) is a name-constraint form, never a presented IP-ID."""
    c = cert(x509.IPAddress(ipaddress.ip_network("192.0.2.0/24")))
    result = verify_service_identity(c, "192.0.2.107")
    assert not result.matched


def test_a_wildcard_has_no_meaning_for_an_ip_reference() -> None:
    assert not matches_service_identity(dns("*.0.2.107"), "192.0.2.107")


# --- internationalised names (sections 2, 6.3, 7.3) -----------------------------------------------


def test_a_u_label_reference_is_converted_to_the_a_label_before_comparing() -> None:
    c = dns("xn--bcher-kva.example")
    assert matches_service_identity(c, "bücher.example")
    assert matches_service_identity(c, "xn--bcher-kva.example")
    assert matches_service_identity(c, "XN--BCHER-KVA.example")
    assert reference_identifier("bücher.example").value == "xn--bcher-kva.example"


def test_a_reference_that_is_not_idna_2008_is_refused() -> None:
    with pytest.raises(InvalidReferenceIdentifier):
        reference_identifier("xn--a.example")
    with pytest.raises(InvalidReferenceIdentifier):
        reference_identifier("a‍b.example")  # ZERO WIDTH JOINER outside its context rule


def test_a_u_label_certificate_name_cannot_exist_so_a_non_ascii_san_does_not_decode() -> None:
    """Section 2: in a DNS-ID "any characters outside the range described in [US-ASCII] are prohibited"."""
    minted = dns("aaaa.example")
    assert minted.raw.count(b"aaaa.example") == 1
    patched = minted.raw.replace(b"aaaa.example", b"aaa" + bytes([255]) + b".example")
    result = verify_service_identity(patched, "aaa.example")
    assert not result.matched
    assert "does not decode" in result.reason


# --- references that are refused ------------------------------------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        "",
        ".",
        "a..b",
        ".example",
        "*.example",
        "example.com:443",
        "fe80::1%eth0",
        "exa mple.com",
        "ex/ample.com",
        "under_score.example",
        "-a.example",
        "a-.example",
        "[not-an-address]",
        "1" * 64 + ".example",
        ".".join(["abcdefghi"] * 30),
    ],
)
def test_a_reference_that_is_not_a_host_is_refused_not_matched(host: str) -> None:
    with pytest.raises(InvalidReferenceIdentifier):
        reference_identifier(host)


def test_the_refusal_is_a_pkix_error_and_a_value_error() -> None:
    with pytest.raises(PkixError):
        matches_service_identity(dns("a.example"), "")
    assert issubclass(InvalidReferenceIdentifier, ValueError)


def test_a_trailing_dot_on_the_reference_is_the_absolute_spelling_of_the_same_name() -> None:
    assert matches_service_identity(dns("www.bigcompany.example"), "www.bigcompany.example.")
    # but a presented identifier with a trailing dot has an empty label and is invalid
    assert not matches_service_identity(dns("www.bigcompany.example."), "www.bigcompany.example")


def test_a_host_that_spells_an_ipv4_address_in_another_form_is_a_dns_name() -> None:
    """Section 3 and RFC 3986 section 3.2.2: only dotted decimal is an IPv4address; the rest is reg-name."""
    for text in ("127.1", "0x7f.0.0.1", "192.0.2.256"):
        assert reference_identifier(text).kind == "DNS-ID"
    assert reference_identifier("192.0.2.255").kind == "IP-ID"
    assert reference_identifier("[::1]").packed == ipaddress.ip_address("::1").packed


def test_bytes_that_are_not_a_certificate_raise_malformed_certificate() -> None:
    with pytest.raises(MalformedCertificate):
        verify_service_identity(b"\x30\x00", "a.example")


def test_a_der_certificate_may_be_passed_as_bytes() -> None:
    c = dns("www.bigcompany.example")
    assert matches_service_identity(c.raw, "www.bigcompany.example")


def test_the_matched_reference_is_the_validated_identity() -> None:
    """Section 6.6: "the client MUST use the matched reference identifier as the validated identity"."""
    result = verify_service_identity(dns("*.bigcompany.example"), "WWW.bigcompany.example")
    assert result.matched
    assert result.reference.value == "www.bigcompany.example"
    assert result.presented == GeneralName("dNSName", "*.bigcompany.example")


def test_the_module_is_reachable_from_the_package() -> None:
    assert pkix.identity.matches_service_identity is matches_service_identity


# --- SRV-ID and URI-ID (sections 6.1.2, 6.2, 6.5 and 7.2; RFC 4985) ------------------------------

# RFC 4985 Appendix A.1: id-on-dnsSRV ::= { id-on 7 }, id-on ::= { id-pkix 8 }, id-pkix {1 3 6 1 5 5 7}
_ID_ON_DNS_SRV = x509.ObjectIdentifier("1.3.6.1.5.5.7.8.7")


def srv_name(text: str | bytes, *, tag: int = 0x16) -> x509.OtherName:
    """An SRVName otherName; `tag` 0x16 is IA5String (`SRVName ::= IA5String (SIZE (1..MAX))`)."""
    raw = text.encode("ascii") if isinstance(text, str) else text
    return x509.OtherName(_ID_ON_DNS_SRV, bytes([tag, len(raw)]) + raw)


def uri(text: str) -> x509.UniformResourceIdentifier:
    return x509.UniformResourceIdentifier(text)


def test_the_srv_id_and_uri_id_examples_of_section_6_1_2() -> None:
    # Example 3 against the IMAP certificate of section 4.2: SRV-IDs _imap.isp.example and
    # _imaps.isp.example, DNS-IDs isp.example and mail.isp.example.
    imap = cert(
        srv_name("_imap.isp.example"),
        srv_name("_imaps.isp.example"),
        x509.DNSName("isp.example"),
        x509.DNSName("mail.isp.example"),
    )
    imaps = srv_reference_identifier("_imaps.isp.example")
    assert (imaps.kind, imaps.service, imaps.value) == ("SRV-ID", "imaps", "isp.example")
    result = verify_reference_identifiers(imap, [imaps, "isp.example", "mail.isp.example"])
    assert result.matched
    assert result.reference == imaps
    assert result.presented is not None
    assert result.presented.kind == "otherName"
    # a certificate restricted to the SRV-ID (section 2: an SRV-ID is restricted) still matches example 3
    assert matches_service_identity(cert(srv_name("_imaps.isp.example")), imaps)

    # Example 4 against the SIP certificate of section 4.2: URI-ID <sip:voice.college.example> and
    # DNS-ID voice.college.example. Section 6.2 splits the reference into voice.college.example and sip.
    sip = uri_reference_identifier("sip:voice.college.example")
    assert (sip.kind, sip.service, sip.value) == ("URI-ID", "sip", "voice.college.example")
    voice = cert(uri("sip:voice.college.example"), x509.DNSName("voice.college.example"))
    result = verify_service_identity(voice, sip)
    assert result.matched
    assert result.presented == GeneralName("uniformResourceIdentifier", "sip:voice.college.example")
    # The rejections of section 6.1.2 (erratum 8173: they follow the fourth example, not the third):
    # "a URI-ID of <sip:www.college.example> would be rejected because the DNS domain name portion does
    # not match", and "a DNS-ID of 'voice.college.example' would be rejected because it lacks the
    # appropriate application service type portion".
    assert not matches_service_identity(cert(uri("sip:www.college.example")), sip)
    assert not matches_service_identity(cert(x509.DNSName("voice.college.example")), sip)

    # Example 5 against the XMPP certificate of section 4.2.
    xmpp = cert(
        srv_name("_xmpp-client.messenger.example"),
        srv_name("_xmpp-server.messenger.example"),
        x509.DNSName("messenger.example"),
    )
    client = srv_reference_identifier("_xmpp-client.messenger.example")
    assert matches_service_identity(xmpp, client)
    restricted = cert(srv_name("_xmpp-server.messenger.example"))
    assert not matches_service_identity(restricted, client)
    assert verify_reference_identifiers(restricted, [client, "messenger.example"]).matched is False


def test_the_service_type_is_combined_only_with_its_own_domain_portion() -> None:
    """Section 6.5: with references _xmpp-client.messenger.example and app.example the client "MUST NOT
    check the combination of an application service type of xmpp-client and a DNS domain name of
    app.example"."""
    refs: list[str | ReferenceIdentifier] = [
        srv_reference_identifier("_xmpp-client.messenger.example"),
        "app.example",
    ]
    assert not verify_reference_identifiers(
        cert(srv_name("_xmpp-client.app.example")), refs
    ).matched
    assert verify_reference_identifiers(cert(x509.DNSName("app.example")), refs).matched
    result = verify_reference_identifiers(cert(srv_name("_xmpp-client.app.example")), refs)
    assert "SRV-ID '_xmpp-client.messenger.example'" in result.reason
    assert "DNS-ID 'app.example'" in result.reason


def test_the_application_service_type_is_compared_case_insensitively() -> None:
    """Section 6.5: the SRV Service and the URI scheme "MUST be matched in a case-insensitive manner"."""
    assert matches_service_identity(
        cert(srv_name("_IMAPS.ISP.Example")), srv_reference_identifier("_imaps.isp.example")
    )
    assert matches_service_identity(
        cert(srv_name("_imaps.isp.example")), srv_reference_identifier("_ImapS.isp.example")
    )
    assert matches_service_identity(
        cert(uri("SIP:Voice.College.Example")),
        uri_reference_identifier("sip:voice.college.example"),
    )
    assert matches_service_identity(
        cert(uri("sip:voice.college.example")),
        uri_reference_identifier("SiP:VOICE.college.example"),
    )
    # the underscore is part of the Service, and a different Service is a different service
    assert not matches_service_identity(
        cert(srv_name("_imap.isp.example")), srv_reference_identifier("_imaps.isp.example")
    )


def test_an_srv_id_never_matches_a_dns_id_and_a_dns_id_never_matches_an_srv_id() -> None:
    """Sections 6.2 and 6.5: an application service type present in the reference MUST also match, and
    a DNS-ID reference has none; the restricted identifier is not read as an unrestricted one."""
    imaps = srv_reference_identifier("_imaps.isp.example")
    assert not matches_service_identity(cert(x509.DNSName("isp.example")), imaps)
    assert not matches_service_identity(cert(srv_name("_imaps.isp.example")), "isp.example")
    assert not matches_service_identity(cert(uri("https://isp.example/")), "isp.example")
    sip = uri_reference_identifier("sip:voice.college.example")
    assert not matches_service_identity(cert(srv_name("_sip.voice.college.example")), sip)
    assert not matches_service_identity(
        cert(uri("sip:voice.college.example")),
        srv_reference_identifier("_sip.voice.college.example"),
    )


def test_a_uri_id_with_another_scheme_does_not_match() -> None:
    sip = uri_reference_identifier("sip:voice.college.example")
    assert not matches_service_identity(cert(uri("sips:voice.college.example")), sip)
    assert not matches_service_identity(cert(uri("https://voice.college.example/")), sip)
    https = uri_reference_identifier("https://www.bigcompany.example/")
    assert not matches_service_identity(cert(uri("http://www.bigcompany.example/")), https)
    assert matches_service_identity(cert(uri("https://www.bigcompany.example/")), https)


def test_only_the_scheme_and_reg_name_of_a_uri_id_are_compared() -> None:
    """Section 7.2: "Any other components are ignored"; RFC 3986 section 3.2 for the authority."""
    https = uri_reference_identifier("https://www.bigcompany.example")
    assert https == uri_reference_identifier("HTTPS://user@WWW.BigCompany.Example:8443/a?b#c")
    assert str(https) == "https://www.bigcompany.example"
    for presented in (
        "https://www.bigcompany.example:443/index.html?q=1#top",
        "https://user@www.bigcompany.example/",
        "https://www.bigcompany.example:/",
    ):
        assert matches_service_identity(cert(uri(presented)), https), presented
    # a userinfo spelling the domain does not stand for the host
    assert not matches_service_identity(
        cert(uri("https://www.bigcompany.example@evil.example/")), https
    )
    # sip parameters and headers are not part of the host (RFC 3261 section 25.1)
    sip = uri_reference_identifier("sip:voice.college.example;transport=tls")
    assert sip.value == "voice.college.example"
    assert matches_service_identity(cert(uri("sip:voice.college.example:5061;transport=tls")), sip)


def test_a_wildcard_in_the_domain_portion_follows_section_6_3() -> None:
    imaps = srv_reference_identifier("_imaps.mail.isp.example")
    assert matches_service_identity(cert(srv_name("_imaps.*.isp.example")), imaps)
    assert not matches_service_identity(
        cert(srv_name("_imaps.*.isp.example")), imaps, wildcards=False
    )
    https = uri_reference_identifier("https://www.bigcompany.example")
    assert matches_service_identity(cert(uri("https://*.bigcompany.example/")), https)
    result = verify_service_identity(cert(uri("https://w*.bigcompany.example/")), https)
    assert not result.matched
    assert [(i.kind, i.value) for i in result.ignored] == [
        ("URI-ID", "https://w*.bigcompany.example/")
    ]


def test_a_u_label_in_an_srv_or_uri_reference_becomes_an_a_label() -> None:
    assert srv_reference_identifier("_imaps.bücher.example").value == "xn--bcher-kva.example"
    ref = uri_reference_identifier("https://bücher.example/")
    assert ref.value == "xn--bcher-kva.example"
    assert matches_service_identity(cert(uri("https://xn--bcher-kva.example/")), ref)


@pytest.mark.parametrize(
    ("presented", "reason"),
    [
        ("imaps.isp.example", "no leading underscore"),
        ("_imaps", "no Name"),
        ("_imaps.", "no Name"),
        ("_.isp.example", "service name"),
        ("_-imaps.isp.example", "service name"),
        ("_im--aps.isp.example", "service name"),
        ("_993.isp.example", "service name"),
        ("_abcdefghijklmnop.isp.example", "service name"),  # 16 characters, RFC 6335 allows 15
        ("_im_aps.isp.example", "service name"),
    ],
)
def test_a_malformed_srv_name_is_ignored(presented: str, reason: str) -> None:
    """RFC 4985 section 2: the SRVName "MUST contain a service name and a domain name" as `_Service.Name`,
    the Service per RFC 2782 as updated by RFC 6335 section 5.1."""
    c = cert(srv_name(presented), srv_name("_imaps.isp.example"))
    result = verify_service_identity(c, srv_reference_identifier("_imaps.isp.example"))
    assert result.matched  # the well-formed entry still matches
    assert [(i.kind, i.value) for i in result.ignored] == [("SRV-ID", presented)]
    assert reason in result.ignored[0].reason
    with pytest.raises(InvalidReferenceIdentifier):
        srv_reference_identifier(presented)


@pytest.mark.parametrize(
    ("raw", "tag", "reason"),
    [
        (b"_imaps.isp.ex\xffample", 0x16, "outside IA5"),
        (b"_imaps.isp.example", 0x0C, "not an IA5String"),  # a UTF8String
        (b"", 0x16, "empty"),
    ],
)
def test_an_srv_name_that_is_not_a_non_empty_ia5_string_is_ignored(
    raw: bytes, tag: int, reason: str
) -> None:
    """RFC 4985 Appendix A.1: `SRVName ::= IA5String (SIZE (1..MAX))`."""
    # `asn1core.build` refuses to encode a value outside the IA5 alphabet, as it should; the hostile
    # certificate is therefore built with a placeholder of the same length and the bytes are swapped in.
    placeholder = bytes(0x78 if b >= 0x80 else b for b in raw)
    built = cert(srv_name(placeholder, tag=tag))
    if placeholder != raw:
        hostile = built.raw.replace(
            bytes([tag, len(raw)]) + placeholder, bytes([tag, len(raw)]) + raw
        )
        assert hostile != built.raw
        built = asn1core.parse_certificate(hostile)
    result = verify_service_identity(built, srv_reference_identifier("_imaps.isp.example"))
    assert not result.matched
    if placeholder != raw:
        # asn1core's strict reader now refuses the whole subjectAltName for a character outside the IA5
        # alphabet (a stronger refusal than ignoring the one name), so nothing is matched and nothing listed.
        assert "outside its X.680 alphabet" in result.reason
        assert result.ignored == ()
        return
    assert len(result.ignored) == 1
    assert result.ignored[0].kind == "SRV-ID"
    assert reason in result.ignored[0].reason


def test_an_other_name_of_another_type_is_neither_matched_nor_listed() -> None:
    other = x509.OtherName(x509.ObjectIdentifier("1.3.6.1.4.1.311.20.2.3"), b"\x0c\x05a@b.c")
    result = verify_service_identity(cert(other), srv_reference_identifier("_imaps.isp.example"))
    assert not result.matched
    assert result.ignored == ()


@pytest.mark.parametrize(
    ("presented", "reason"),
    [
        ("voice.college.example", "no RFC 3986 scheme"),
        ("1sip:voice.college.example", "no RFC 3986 scheme"),
        ("mailto:admin@voice.college.example", "no host component"),
        ("sip:alice@voice.college.example", "user part"),
        ("sip:192.0.2.107", "IPv4address"),
        ("https://192.0.2.107/", "IPv4address"),
        ("https://[2001:db8::abcd]/", "IP-literal"),
        ("https:///path", "empty"),
        ("https://b%C3%BCcher.example/", "percent-encoded"),
    ],
)
def test_a_uri_without_a_scheme_and_a_reg_name_host_is_not_a_uri_id(
    presented: str, reason: str
) -> None:
    """Section 7.2: without both a "scheme" and a reg-name "host" the entry "is not a valid URI-ID and
    MUST be ignored"; the same text as a reference is refused."""
    ref = uri_reference_identifier("sip:voice.college.example")
    result = verify_service_identity(cert(uri(presented)), ref)
    assert not result.matched
    assert [(i.kind, i.value) for i in result.ignored] == [("URI-ID", presented)]
    assert reason in result.ignored[0].reason
    with pytest.raises(InvalidReferenceIdentifier):
        uri_reference_identifier(presented)


@pytest.mark.parametrize(
    "text",
    ["", "_*.isp.example", "_imaps.*.isp.example", "_imaps.isp_example", "_imaps.isp..example"],
)
def test_an_srv_reference_that_is_not_service_and_fqdn_is_refused(text: str) -> None:
    with pytest.raises(InvalidReferenceIdentifier):
        srv_reference_identifier(text)


def test_an_empty_reference_list_and_a_url_host_are_refused() -> None:
    with pytest.raises(InvalidReferenceIdentifier):
        verify_reference_identifiers(dns("a.example"), [])
    with pytest.raises(InvalidReferenceIdentifier):
        uri_reference_identifier("https://*.bigcompany.example/")
    # a URI is not a host: reference_identifier still refuses it
    with pytest.raises(InvalidReferenceIdentifier):
        reference_identifier("sip:voice.college.example")


def test_the_srv_name_oid_is_the_one_of_rfc_4985() -> None:
    assert ID_ON_DNS_SRV == (1, 3, 6, 1, 5, 5, 7, 8, 7)
    assert _ID_ON_DNS_SRV.dotted_string == ".".join(map(str, ID_ON_DNS_SRV))
