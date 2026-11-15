"""Service identity of a server certificate (RFC 9525, which obsoletes RFC 6125).

Does a server's end-entity certificate vouch for the host a client meant to reach? RFC 9525 answers it
from the subjectAltName extension and from nothing else: "The Common Name RDN MUST NOT be used to
identify a service" and "other RDNs within the subjectName MUST NOT be used to identify a service"
(section 2). A certificate with no subjectAltName therefore matches nothing, however its subject reads.

What is implemented, and where the document says it:

* `reference_identifier` builds the one reference identifier of a host the caller names (section 6.1.1): an
  IP-ID when the text is an IPv4 or IPv6 address (section 3: test for an IPv4 address first, as the
  "first-match-wins" algorithm of RFC 3986 section 3.2.2 does), otherwise a DNS-ID, which "MUST be used
  directly as the DNS domain name" (section 6.2). A host with U-labels is converted to A-labels through
  `idnawire` before anything is compared (section 6.3, "MUST convert any U-labels to A-labels").
* DNS-ID matching (section 6.3): the labels are compared one by one as case-insensitive ASCII. A wildcard
  presented identifier matches only when "there is only one wildcard character" and it is "the complete
  content of the left-most label"; otherwise "the presented identifier is invalid and MUST be ignored".
  The wildcard stands for exactly one label ("A wildcard in a presented identifier can only match one
  label"), so `*.example.com` matches neither `example.com` nor `a.b.example.com`.
* IP-ID matching (sections 6.2 and 6.4): the octets of the reference equal the octets of an iPAddress
  entry, "with no partial (e.g., network-level) matching". An IPv4 reference never matches a dNSName that
  spells the same digits, and a dNSName reference never matches an iPAddress (section 7.4: classify an
  identifier once and consistently).
* SRV-ID and URI-ID matching (sections 6.2 and 6.5). `srv_reference_identifier("_imaps.isp.example")` and
  `uri_reference_identifier("sip:voice.college.example")` build the two restricted reference identifiers;
  `verify_service_identity` takes one of them in place of a host, and `verify_reference_identifiers`
  takes the client's whole list ("The search succeeds if any presented identifier matches one of the
  reference identifiers", section 6.2). Each reference is split into a DNS domain name portion and an
  application service type: for an SRV-ID "the DNS domain name portion is the Name and the application
  service type portion is the Service"; for a URI-ID the domain portion "is the 'reg-name' part of the
  'host' component and the application service type portion is the scheme" (section 6.2). The domain
  portion is matched by the section 6.3 rules (wildcard included, since section 6.3 applies to "a
  presented identifier whose DNS domain name portion contains the wildcard character"), and "If an
  application service type is present, it MUST also match" (section 6.2): the SRV Service "MUST be matched
  in a case-insensitive manner", underscore included (section 6.5), and the URI scheme likewise, without
  the colon (section 6.5). The service type is "combined only with the DNS domain name portion of the
  SRV-ID or URI-ID itself" (section 6.5), so an SRV-ID reference never matches a dNSName entry and a DNS-ID
  reference never matches an SRVName or a URI entry, whatever the domain spells (the section 6.1.2
  rejection of a DNS-ID "because it lacks the appropriate application service type portion").
* An SRV-ID is the otherName whose type-id is id-on-dnsSRV, `{ id-on 7 }` with `id-on ::= { id-pkix 8 }`,
  so 1.3.6.1.5.5.7.8.7, and whose value is `SRVName ::= IA5String (SIZE (1..MAX))` in the `_Service.Name`
  form (RFC 4985 section 2 and Appendix A.1, EXPLICIT TAGS, so the IA5String sits inside the otherName's
  `[0]`). An SRVName that does not decode, is not an IA5String, has no leading underscore, has no Name, or
  whose Service is not an RFC 6335 section 5.1 service name (1 to 15 letters, digits and hyphens, at least
  one letter, no leading, trailing or adjacent hyphens; RFC 6335 updates RFC 2782, whose Service RFC 4985
  defers to) is invalid and ignored, listed in `IdentityMatch.ignored`. The same text in a reference is
  refused with `InvalidReferenceIdentifier`.
* A URI-ID "MUST include both a 'scheme' and a 'host' component that matches the 'reg-name' rule; if the
  entry does not include both, it is not a valid URI-ID and MUST be ignored. Any other components are
  ignored" (section 7.2). The scheme is RFC 3986 section 3.1's `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`;
  the host is read from the authority after `//` (RFC 3986 section 3.2: userinfo before the last `@` and
  a `:port` removed). An IP-literal or an IPv4address host is not a reg-name (RFC 3986 section 3.2.2,
  "first-match-wins"), so such an entry is not a valid URI-ID and is ignored, and such a reference is
  refused: section 6.2 notes that "A URI that contains an IP address might be matched against an IP-ID in
  place of a URI-ID by some lenient clients", and a caller who wants that asks `reference_identifier` for
  the IP-ID.
* No Common Name fallback, no other subject attribute, no rfc822Name fallback, and a URI entry or SRVName
  is never read as a DNS-ID.

Decisions where the document is silent, also in docs/rfc-map.md:

* A lone `*` is not a usable wildcard: at least `min_suffix_labels` labels (default 1) must stand to the
  right of it. The document leaves public suffixes out of scope (section 7.1: "Protection against a
  wildcard that identifies a public suffix ... is beyond the scope of this document"), so `*.com` is not
  refused by default; a caller with a public suffix list raises `min_suffix_labels` or checks it itself.
* One trailing dot on the reference ("example.com.") is the absolute spelling of the same FQDN and is
  removed. A presented identifier with an empty label, trailing dot included, is invalid and ignored.
* The labels of a reference must be letters, digits and hyphen once converted ("preferred name syntax",
  section 6.3), which also keeps `*`, `/`, `:` and whitespace out of a reference. An underscore is refused.
* `sip` and `sips` URIs carry no `//` authority (RFC 3261 section 25.1: `"sip:" [ userinfo ] hostport`), yet
  section 6.2 splits `<sip:voice.college.example>` into a domain portion and a scheme. For those two
  schemes only, the host is the text after the colon up to the first `;`, `?` or `#`, with a `:port`
  removed; one with a userinfo (an `@`) names "an individual user, not a domain" and is not a service
  identifier (RFC 5922 section 7.1). Any other URI without `//` has no host component and is ignored or
  refused: section 6.2 says the document "does not describe how a URI that contains no 'host' component
  can be matched", and reading a host out of, say, a `mailto:` URI would invent one.
* Section 6.4 describes matching an IP address in the host of a URI-ID; section 7.2 makes a host that is
  not a reg-name an invalid URI-ID. pkix follows section 7.2 (see above) and does not match IP hosts in
  URIs.
* A percent-encoded host is not in the A-label form section 2 requires of the domain portion and never
  matches; a reference with one is refused. One trailing dot on a reference's domain portion is removed,
  as for a DNS-ID.
* The `wildcards` and `min_suffix_labels` options apply to the domain portion of an SRV-ID and a URI-ID
  exactly as to a DNS-ID; RFC 4985 itself defines no wildcard.
* RFC 4985 section 2 says a present SRVName "MUST NOT be used to identify a host" unless the security
  protocol specifies the name form or local policy configures it. Building an SRV-ID reference is that
  configuration: a caller who does not want SRV-IDs never builds one.

The certificate's own validity, its chain and its revocation are `pkix.result.validate`'s; this module
decides one question only, and a caller must ask both.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass

import asn1core
import idnawire

from . import _parse
from .errors import InvalidReferenceIdentifier, MalformedCertificate, MalformedExtension
from .extensions import duplicate_extension
from .names import SUBJECT_ALT_NAME, GeneralName, parse_subject_alt_name

__all__ = [
    "ID_ON_DNS_SRV",
    "IdentityMatch",
    "IgnoredIdentifier",
    "ReferenceIdentifier",
    "dns_id_matches",
    "matches_service_identity",
    "reference_identifier",
    "srv_reference_identifier",
    "uri_reference_identifier",
    "verify_reference_identifiers",
    "verify_service_identity",
]

_LDH = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
_MAX_NAME_OCTETS = 253
_MAX_LABEL_OCTETS = 63

# RFC 4985 Appendix A.1: id-pkix {1 3 6 1 5 5 7}, id-on { id-pkix 8 }, id-on-dnsSRV { id-on 7 }.
ID_ON_DNS_SRV = (1, 3, 6, 1, 5, 5, 7, 8, 7)
_IA5_STRING = 22
_OID = 6
# RFC 6335 section 5.1: 1 to 15 letters, digits and hyphens, at least one letter, no hyphen at either
# end and no two adjacent.
_SERVICE_NAME = re.compile(r"(?=.{1,15}\Z)(?=[0-9-]*[A-Za-z])[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*\Z")
# RFC 3986 section 3.1: scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*\Z")
_PORT = re.compile(r":[0-9]*\Z")
_SIP_SCHEMES = frozenset({"sip", "sips"})
_KINDS = frozenset({"DNS-ID", "IP-ID", "SRV-ID", "URI-ID"})


@dataclass(frozen=True, slots=True)
class ReferenceIdentifier:
    """A reference identifier (RFC 9525 section 1.5): `kind` is "DNS-ID", "IP-ID", "SRV-ID" or "URI-ID".

    `value` is the A-label, lowercase DNS name or the textual IP address; for an SRV-ID or a URI-ID it is
    the DNS domain name portion (section 6.2). `packed` holds the 4 or 16 octets of an IP-ID and is empty
    otherwise. `service` is the application service type in lowercase, the SRV Service without its
    underscore or the URI scheme without its colon, and is empty for a DNS-ID and an IP-ID.
    """

    kind: str
    value: str
    packed: bytes = b""
    service: str = ""

    def __str__(self) -> str:
        if self.kind == "SRV-ID":
            return f"_{self.service}.{self.value}"
        if self.kind == "URI-ID":
            return f"{self.service}:{'' if self.service in _SIP_SCHEMES else '//'}{self.value}"
        return self.value


@dataclass(frozen=True, slots=True)
class IgnoredIdentifier:
    """A presented identifier that RFC 9525 says is invalid or that the caller's policy turned off."""

    kind: str
    value: str | bytes
    reason: str


@dataclass(frozen=True, slots=True)
class IdentityMatch:
    """The outcome of one service-identity check.

    `matched` is the answer. When it is true `reference` is "the validated identity of the application
    service" (section 6.6) and `presented` is the subjectAltName entry that matched. When it is false
    `reason` says why: no subjectAltName, an unreadable one, or no entry matching. `ignored` lists the
    presented identifiers that were skipped as invalid.
    """

    matched: bool
    reference: ReferenceIdentifier
    presented: GeneralName | None
    ignored: tuple[IgnoredIdentifier, ...]
    reason: str = ""


def reference_identifier(host: str) -> ReferenceIdentifier:
    """The reference identifier of `host`, an FQDN (U-labels allowed), an IPv4 address or an IPv6 address.

    An IPv6 address may be written in brackets, as in a URI. Raises `InvalidReferenceIdentifier` for
    anything else: an empty name, an empty label, a name over 253 octets or a label over 63, a port, a
    zone identifier, a wildcard (the document covers wildcards "in presented identifiers, not wildcard
    characters in reference identifiers"), or a label that is not IDNA 2008.
    """
    if not isinstance(host, str) or not host:
        raise InvalidReferenceIdentifier("the reference host is empty")
    text = host
    if text.startswith("[") and text.endswith("]") and ":" in text:
        text = text[1:-1]
    if "%" in text:
        raise InvalidReferenceIdentifier(f"{host!r} carries a zone identifier, which has no octets")
    try:
        v4 = ipaddress.IPv4Address(text)
    except ValueError:
        pass
    else:
        return ReferenceIdentifier("IP-ID", str(v4), v4.packed)
    if ":" in text:
        try:
            v6 = ipaddress.IPv6Address(text)
        except ValueError as exc:
            raise InvalidReferenceIdentifier(
                f"{host!r} is neither an IPv6 address nor a host"
            ) from exc
        return ReferenceIdentifier("IP-ID", str(v6), v6.packed)
    return ReferenceIdentifier("DNS-ID", _dns_reference(text, host), b"")


def srv_reference_identifier(srv: str) -> ReferenceIdentifier:
    """The SRV-ID reference identifier `_Service.Name` (RFC 9525 section 6.2, RFC 4985 section 2).

    `srv` is written as in the examples of section 6.1.2, `_imaps.isp.example`: an underscore, an RFC 6335
    section 5.1 service name, a dot, and an FQDN (U-labels allowed, converted to A-labels). Raises
    `InvalidReferenceIdentifier` for anything else.
    """
    if not isinstance(srv, str) or not srv:
        raise InvalidReferenceIdentifier("the SRV-ID reference is empty")
    problem, service, name = _split_srv(srv)
    if problem is not None:
        raise InvalidReferenceIdentifier(f"{srv!r} is not an SRV-ID: {problem}")
    return ReferenceIdentifier("SRV-ID", _dns_reference(name, srv), b"", service.lower())


def uri_reference_identifier(uri: str) -> ReferenceIdentifier:
    """The URI-ID reference identifier of `uri` (RFC 9525 sections 6.2 and 7.2).

    Only the scheme and the reg-name host are kept: `https://www.bigcompany.example:8443/path` and
    `HTTPS://www.bigcompany.example` give the same reference. Raises `InvalidReferenceIdentifier` for a URI
    without a scheme or without a reg-name host, which includes a host that is an IP address (ask
    `reference_identifier` for that IP-ID) and a `sip:` URI with a user part.
    """
    if not isinstance(uri, str) or not uri:
        raise InvalidReferenceIdentifier("the URI-ID reference is empty")
    problem, scheme, host = _split_uri(uri)
    if problem is not None:
        raise InvalidReferenceIdentifier(f"{uri!r} is not a URI-ID: {problem}")
    return ReferenceIdentifier("URI-ID", _dns_reference(host, uri), b"", scheme.lower())


def _split_srv(text: str) -> tuple[str | None, str, str]:
    """`_Service.Name` into (problem, Service without underscore, Name); problem is None when well formed."""
    if not text.startswith("_"):
        return "no leading underscore before the Service", "", ""
    service, dot, name = text[1:].partition(".")
    if not dot or not name:
        return "no Name after the Service", "", ""
    if not _SERVICE_NAME.match(service):
        return f"Service {service!r} is not an RFC 6335 service name", "", ""
    return None, service, name


def _split_uri(text: str) -> tuple[str | None, str, str]:
    """A URI into (problem, scheme, reg-name host); problem is None when both are present."""
    scheme, colon, rest = text.partition(":")
    if not colon or not _SCHEME.match(scheme):
        return "no RFC 3986 scheme", "", ""
    if rest.startswith("//"):
        authority = re.split(r"[/?#]", rest[2:], maxsplit=1)[0]
        _, _, hostport = authority.rpartition("@")
    elif scheme.lower() in _SIP_SCHEMES:
        hostport = re.split(r"[;?#]", rest, maxsplit=1)[0]
        if "@" in hostport:
            return "a sip user part names a user, not a domain (RFC 5922 sec. 7.1)", "", ""
    else:
        return "no host component", "", ""
    if hostport.startswith("["):
        return "the host is an IP-literal, not a reg-name", "", ""
    host = _PORT.sub("", hostport)
    if not host:
        return "the host is empty", "", ""
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        pass
    else:
        return "the host is an IPv4address, not a reg-name", "", ""
    if "%" in host:
        return "the host is percent-encoded, not A-labels", "", ""
    return None, scheme, host


def _dns_reference(text: str, original: str) -> str:
    if text.endswith("."):
        text = text[:-1]
    if not text:
        raise InvalidReferenceIdentifier(f"{original!r} has no labels")
    if "" in text.split("."):
        raise InvalidReferenceIdentifier(f"{original!r} has an empty label")
    kinds = {idnawire.classify(label) for label in text.split(".")}
    if idnawire.LabelKind.UNICODE in kinds or idnawire.LabelKind.XN in kinds:
        try:
            text = idnawire.to_ascii(text, idnawire.Mode.LOOKUP, strict_ldh=False)
        except idnawire.IdnaError as exc:
            raise InvalidReferenceIdentifier(
                f"{original!r} is not an IDNA 2008 name: {exc}"
            ) from exc
    text = text.lower()
    if len(text) > _MAX_NAME_OCTETS:
        raise InvalidReferenceIdentifier(f"{original!r} is over {_MAX_NAME_OCTETS} octets")
    for label in text.split("."):
        if not label or len(label) > _MAX_LABEL_OCTETS:
            raise InvalidReferenceIdentifier(f"{original!r} has a label of {len(label)} octets")
        if not set(label) <= _LDH or label[0] == "-" or label[-1] == "-":
            raise InvalidReferenceIdentifier(
                f"label {label!r} of {original!r} is not letters, digits and hyphen"
            )
    return text


def _wildcard_problem(presented: str, min_suffix_labels: int) -> str | None:
    """Why a presented identifier containing `*` is invalid (section 6.3), or None when it is usable."""
    labels = presented.split(".")
    if presented.count("*") != 1:
        return "more than one wildcard character"
    if labels[0] != "*":
        return "the wildcard is not the complete content of the left-most label"
    if len(labels) - 1 < max(min_suffix_labels, 1):
        return "too few labels to the right of the wildcard"
    if "" in labels:
        return "an empty label"
    return None


def dns_id_matches(
    presented: str,
    reference: str,
    *,
    wildcards: bool = True,
    min_suffix_labels: int = 1,
) -> bool:
    """RFC 9525 section 6.3 for one dNSName: does `presented` match the DNS reference `reference`?

    `reference` must already be a reference DNS name (see `reference_identifier`). An invalid wildcard
    presented identifier is "ignored", which here is `False`. With `wildcards=False` a presented
    identifier containing `*` never matches ("A technology MAY disallow the use of the wildcard
    character", section 3).
    """
    lowered = presented.lower()
    ref_labels = reference.lower().split(".")
    if "*" in lowered:
        if not wildcards or _wildcard_problem(lowered, min_suffix_labels) is not None:
            return False
        labels = lowered.split(".")
        return len(labels) == len(ref_labels) and labels[1:] == ref_labels[1:]
    return lowered.split(".") == ref_labels


def _certificate(certificate: asn1core.Certificate | bytes) -> asn1core.Certificate:
    if isinstance(certificate, asn1core.Certificate):
        return certificate
    try:
        return _parse.parse_certificate(certificate)
    except asn1core.Asn1Error as exc:
        raise MalformedCertificate(f"not a DER certificate: {exc}") from exc


def verify_service_identity(
    certificate: asn1core.Certificate | bytes,
    host: str | ReferenceIdentifier,
    *,
    wildcards: bool = True,
    min_suffix_labels: int = 1,
) -> IdentityMatch:
    """Check that `certificate` presents an identifier matching `host` (RFC 9525 section 6).

    `host` is a host name or IP address, turned into a DNS-ID or an IP-ID by `reference_identifier`, or a
    `ReferenceIdentifier` already built (an SRV-ID from `srv_reference_identifier`, a URI-ID from
    `uri_reference_identifier`). Only the subjectAltName extension is read. A subjectAltName that does not
    decode, or a certificate without one, is a mismatch (`reason` says which), never an error and never a
    fallback to the subject. Raises `InvalidReferenceIdentifier` for a bad `host` and
    `MalformedCertificate` for bytes that are not a certificate.
    """
    return verify_reference_identifiers(
        certificate, (host,), wildcards=wildcards, min_suffix_labels=min_suffix_labels
    )


def verify_reference_identifiers(
    certificate: asn1core.Certificate | bytes,
    references: Iterable[str | ReferenceIdentifier],
    *,
    wildcards: bool = True,
    min_suffix_labels: int = 1,
) -> IdentityMatch:
    """RFC 9525 section 6.2 over the client's list of reference identifiers.

    "The search fails if the client exhausts its list of reference identifiers without finding a match.
    The search succeeds if any presented identifier matches one of the reference identifiers", and the
    search stops there. The references are tried in the order given; on a match `reference` is the one
    that matched, otherwise the first one. A string is passed through `reference_identifier`. Raises
    `InvalidReferenceIdentifier` for an empty list or a bad reference, before the certificate is read.
    """
    refs = tuple(
        r if isinstance(r, ReferenceIdentifier) else reference_identifier(r) for r in references
    )
    if not refs:
        raise InvalidReferenceIdentifier("no reference identifier was given")
    for ref in refs:
        if ref.kind not in _KINDS:
            raise InvalidReferenceIdentifier(f"unknown reference identifier type {ref.kind!r}")
    first = refs[0]
    cert = _certificate(certificate)
    repeated = duplicate_extension(cert.extensions)
    if repeated is not None:
        return IdentityMatch(
            False,
            first,
            None,
            (),
            f"the certificate has more than one instance of extension {repeated} (RFC 5280 sec. 4.2)",
        )
    extension = cert.extension(SUBJECT_ALT_NAME)
    if extension is None:
        return IdentityMatch(False, first, None, (), "the certificate has no subjectAltName")
    try:
        names = parse_subject_alt_name(extension) or ()
    except MalformedExtension as exc:
        return IdentityMatch(False, first, None, (), f"the subjectAltName does not decode: {exc}")
    ignored: list[IgnoredIdentifier] = []
    for reference in refs:
        # an entry already listed while trying an earlier reference is not listed twice
        seen = frozenset(ignored)
        for name in names:
            matched, problem = _presented_matches(name, reference, wildcards, min_suffix_labels)
            if problem is not None and problem not in seen:
                ignored.append(problem)
            if matched:
                return IdentityMatch(True, reference, name, tuple(ignored))
    if len(refs) == 1:
        reason = f"no {first.kind} of the subjectAltName matches {str(first)!r}"
    else:
        wanted = ", ".join(f"{r.kind} {str(r)!r}" for r in refs)
        reason = f"no entry of the subjectAltName matches any of {wanted}"
    return IdentityMatch(False, first, None, tuple(ignored), reason)


def _presented_matches(
    name: GeneralName, reference: ReferenceIdentifier, wildcards: bool, min_suffix_labels: int
) -> tuple[bool, IgnoredIdentifier | None]:
    """Does one subjectAltName entry match one reference? The second item is set when it is invalid.

    Only the entry type that carries the reference's identifier type is looked at (section 7.4: classify
    once): an iPAddress for an IP-ID, a dNSName for a DNS-ID, an SRVName otherName for an SRV-ID and a
    uniformResourceIdentifier for a URI-ID.
    """
    if reference.kind == "IP-ID":
        if name.kind != "iPAddress" or not isinstance(name.value, bytes):
            return False, None
        if name.value == reference.packed:
            return True, None
        if len(name.value) not in (4, 16):
            return False, IgnoredIdentifier("IP-ID", name.value, "not a 4 or 16 octet address")
        return False, None
    if reference.kind == "DNS-ID":
        if name.kind != "dNSName" or not isinstance(name.value, str):
            return False, None
        return _domain_matches(
            "DNS-ID", name.value, name.value, reference, wildcards, min_suffix_labels
        )
    if reference.kind == "SRV-ID":
        if name.kind != "otherName" or not isinstance(name.value, bytes):
            return False, None
        srv, problem = _srv_name(name.value)
        if srv is None:
            return False, None  # an otherName of another type-id
        if problem is not None:
            return False, IgnoredIdentifier("SRV-ID", name.value, problem)
        problem, service, domain = _split_srv(srv)
        if problem is not None:
            return False, IgnoredIdentifier("SRV-ID", srv, problem)
        # section 6.5: the Service "MUST be matched in a case-insensitive manner"
        if service.lower() != reference.service:
            return False, None
        return _domain_matches("SRV-ID", srv, domain, reference, wildcards, min_suffix_labels)
    if name.kind != "uniformResourceIdentifier" or not isinstance(name.value, str):
        return False, None
    problem, scheme, host = _split_uri(name.value)
    if problem is not None:
        return False, IgnoredIdentifier("URI-ID", name.value, problem)
    # section 6.5: the scheme "MUST be matched in a case-insensitive manner"
    if scheme.lower() != reference.service:
        return False, None
    return _domain_matches("URI-ID", name.value, host, reference, wildcards, min_suffix_labels)


def _domain_matches(
    kind: str,
    presented: str,
    domain: str,
    reference: ReferenceIdentifier,
    wildcards: bool,
    min_suffix_labels: int,
) -> tuple[bool, IgnoredIdentifier | None]:
    """Section 6.3 on the DNS domain name portion `domain` of the presented identifier `presented`."""
    lowered = domain.lower()
    if "*" in lowered:
        problem = (None if wildcards else "wildcards are turned off") or _wildcard_problem(
            lowered, min_suffix_labels
        )
        if problem is not None:
            return False, IgnoredIdentifier(kind, presented, problem)
    matched = dns_id_matches(
        domain, reference.value, wildcards=wildcards, min_suffix_labels=min_suffix_labels
    )
    return matched, None


def _srv_name(raw: bytes) -> tuple[str | None, str | None]:
    """The SRVName text of an otherName encoding (RFC 4985 Appendix A.1), and why it is invalid.

    Returns (None, None) for an otherName of another type-id, (text, None) for a well-formed SRVName and
    ("", problem) for an id-on-dnsSRV otherName whose value is not an IA5String of at least one character.
    """
    try:
        node, end = asn1core.decode(raw, der=True)
    except asn1core.Asn1Error:
        return None, None
    if end != len(raw) or not node.constructed or len(node.children) != 2:
        return None, None
    type_id, wrapped = node.children
    if not type_id.tag.is_universal() or type_id.tag.number != _OID or type_id.payload is None:
        return None, None
    try:
        if asn1core.decode_oid(type_id.payload) != ID_ON_DNS_SRV:
            return None, None
    except asn1core.Asn1Error:
        return None, None
    if (
        wrapped.tag.tag_class is not asn1core.TagClass.context
        or wrapped.tag.number != 0
        or not wrapped.constructed
        or len(wrapped.children) != 1
    ):
        return "", "the SRVName is not an explicitly tagged [0] value"
    text = wrapped.children[0]
    if not text.tag.is_universal() or text.tag.number != _IA5_STRING or text.payload is None:
        return "", "the SRVName is not an IA5String"
    if not text.payload:
        return "", "the SRVName is empty; SRVName is IA5String (SIZE (1..MAX))"
    if not text.payload.isascii():
        return "", "the SRVName has octets outside IA5 (ASCII)"
    return text.payload.decode("ascii"), None


def matches_service_identity(
    certificate: asn1core.Certificate | bytes,
    host: str | ReferenceIdentifier,
    *,
    wildcards: bool = True,
    min_suffix_labels: int = 1,
) -> bool:
    """`verify_service_identity(...).matched`, the shape `tlswire.PkixAuthenticator` takes as a matcher."""
    return verify_service_identity(
        certificate, host, wildcards=wildcards, min_suffix_labels=min_suffix_labels
    ).matched
