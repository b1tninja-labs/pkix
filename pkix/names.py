"""General names and name constraints (RFC 5280 sections 4.2.1.6, 4.2.1.10, 6.1.3(b)-(c), 6.1.4(g)).

Name constraints bind every certificate below the one that carries them: "all subject names in
subsequent certificates in a certification path MUST be located" in the permitted space, and a name
matching an excluded subtree "is invalid regardless of information appearing in the permittedSubtrees"
(section 4.2.1.10). This module decodes the extension, keeps the running `permitted_subtrees` and
`excluded_subtrees` state of section 6.1.2(b) and (c), updates it as section 6.1.4(g) says
(intersection for permitted, union for excluded), and checks a certificate against it.

Name forms with a comparison here: directoryName (RFC 5280 section 7.1, through `asn1core`),
dNSName, rfc822Name, uniformResourceIdentifier (host part) and iPAddress. For the forms the document
leaves undefined (otherName, x400Address, ediPartyName, registeredID), a constraint that covers a
name of that form is not guessed at: section 4.2.1.10 says "the application MUST either process the
constraint or reject the certificate", and `UnsupportedConstraint` is the rejection.

Decisions where the text is silent or was changed, each also in docs/rfc-map.md:

* RFC 9549 section 2.2 removes the mailbox constraint ("root@example.com") from rfc822Name. A
  constraint carrying "@" is refused as unsupported, not read the old way.
* dNSName constraint with a leading period (".example.com") is not in section 4.2.1.10's DNS
  paragraph, which says "host.example.com" and "adding zero or more labels". It is read the way the
  same section reads URI and mailbox constraints: one or more labels, the bare host excluded.
* RFC 9598 section 3 SmtpUTF8Mailbox (otherName, id-on 9) is read as the kind "SmtpUTF8Mailbox" and
  compared under the rfc822Name constraints, as section 6 says: the local part and "@" are stripped
  and the domain compared as for rfc822Name. The domain must be ASCII, since "labels that include
  non-ASCII characters MUST be stored in A-label (rather than U-label) form", and the value must
  carry no byte order mark. Whether the local part is ASCII (when rfc822Name was the right form) is
  the issuer's obligation and is not checked. Any other otherName stays opaque.
* Email domains are compared in the form RFC 9598 section 5 sets up: every U-label becomes an A-label
  through `idnawire` (RFC 5891 section 5.5, IDNA 2008, no mapping), and NR-LDH and A-labels are
  lowercased. The domain of an rfc822Name or SmtpUTF8Mailbox that is under an rfc822Name constraint, and
  the constraint itself, go through `mailbox_domain_form`: an A-label that is not a valid IDNA 2008
  A-label is `MalformedExtension` (RFC 9598 section 4: such domains "MUST conform to IDNA2008"). An
  all-ASCII domain with no `xn--` label is left alone apart from case. The Unicode version of the check
  is the interpreter's (`idnawire.unicode_version()`); a label using a newer code point is refused.
  Local parts are never normalised (RFC 9598 section 5).
* DNS comparison is a case-insensitive exact match label by label (RFC 9549 section 2.3). A name
  that is not ASCII is not an A-label and is refused as malformed.
* domainComponent (RFC 9549 section 2.4, replacing RFC 5280 section 7.3's first paragraph): "Each
  domainComponent attribute represents a single label", and to represent an IDN label "the
  implementation MUST convert all U-labels to A-labels". When a directoryName constraint is compared
  (sec. 4.2.1.10, and the intersection of 6.1.4(g)), a DC value carrying a non-ASCII character is read
  as a U-label and replaced by its A-label through `idnawire` (RFC 5891 section 5.5, IDNA 2008, lookup,
  no mapping) on both the name and the constraint, before `asn1core.within` compares them; the rest of
  the comparison (section 7.3's case-insensitive exact match) is `asn1core`'s. The document says what
  an issuer must encode and not what a relying party does with a value that breaks it, so the decision
  here: a non-ASCII DC that is not one valid U-label (it holds a ".", or fails IDNA 2008, an uppercase
  letter included) has no A-label to compare and is refused with `MalformedExtension`, as an email
  domain that is not IDNA 2008 is. An all-ASCII DC value is left exactly as `asn1core` compares it, an
  `xn--` label and a dotted ASCII value included. Chain building (issuer to subject) compares names
  through `asn1core.names_equal` and does not apply this conversion. A DC-derived DNS name is not
  checked against dNSName constraints: RFC 5280 does not ask for it (erratum 3693, rejected, proposed
  it) and RFC 9549 adds no such rule.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping
from dataclasses import dataclass, field

import asn1core
import idnawire

from .errors import MalformedExtension, UnsupportedConstraint

__all__ = [
    "GeneralName",
    "NameConstraints",
    "NameViolation",
    "Subtree",
    "certificate_names",
    "check_certificate",
    "constraint_holds",
    "mailbox_comparison_form",
    "mailbox_domain_form",
    "mailboxes_equivalent",
    "parse_general_name",
    "parse_name_constraints",
    "parse_subject_alt_name",
]

SUBJECT_ALT_NAME = "2.5.29.17"
NAME_CONSTRAINTS = "2.5.29.30"
EMAIL_ADDRESS = (1, 2, 840, 113549, 1, 9, 1)
#: domainComponent, 0.9.2342.19200300.100.1.25 (RFC 4519 section 2.4).
DOMAIN_COMPONENT = (0, 9, 2342, 19200300, 100, 1, 25)

_KINDS = {
    0: "otherName",
    1: "rfc822Name",
    2: "dNSName",
    3: "x400Address",
    4: "directoryName",
    5: "ediPartyName",
    6: "uniformResourceIdentifier",
    7: "iPAddress",
    8: "registeredID",
}
_SUPPORTED = frozenset(
    {
        "rfc822Name",
        "SmtpUTF8Mailbox",
        "dNSName",
        "directoryName",
        "uniformResourceIdentifier",
        "iPAddress",
    }
)
#: RFC 9598 section 3: id-on-SmtpUTF8Mailbox ::= { id-on 9 }, id-on being 1.3.6.1.5.5.7.8.
ID_ON_SMTP_UTF8_MAILBOX = (1, 3, 6, 1, 5, 5, 7, 8, 9)
_UTF8_STRING = 12
#: The constraint list a name is compared against: SmtpUTF8Mailbox has no constraint form of its
#: own, RFC 9598 section 6 applies the rfc822Name constraints to it.
_CONSTRAINT_KIND = {"SmtpUTF8Mailbox": "rfc822Name"}

type NameValue = str | bytes | asn1core.Name


@dataclass(frozen=True, slots=True)
class GeneralName:
    """One GeneralName: its choice by name and its value.

    `value` is `str` for rfc822Name, SmtpUTF8Mailbox (an otherName, RFC 9598), dNSName,
    uniformResourceIdentifier and registeredID (dotted),
    an `asn1core.Name` for directoryName, and the content octets for iPAddress; for the forms with
    no comparison here it is the whole encoding.
    """

    kind: str
    value: NameValue


@dataclass(frozen=True, slots=True)
class Subtree:
    """A GeneralSubtree: `base` with `minimum` and `maximum` (RFC 5280 section 4.2.1.10)."""

    base: GeneralName
    minimum: int = 0
    maximum: int | None = None


@dataclass(frozen=True, slots=True)
class NameConstraints:
    """The running constraint state, or one extension's contribution to it.

    A name type absent from `permitted` is unconstrained; present with no subtrees it permits
    nothing (an intersection that came out empty). `excluded` only ever grows.
    """

    permitted: Mapping[str, tuple[Subtree, ...]] = field(default_factory=dict)
    excluded: Mapping[str, tuple[Subtree, ...]] = field(default_factory=dict)

    def restrict(self, extension: NameConstraints) -> NameConstraints:
        """RFC 5280 section 6.1.4(g): intersect the permitted subtrees, union the excluded ones.

        A name type the extension's permittedSubtrees does not mention is left as it was.
        """
        permitted = dict(self.permitted)
        for kind, new in extension.permitted.items():
            old = permitted.get(kind)
            permitted[kind] = new if old is None else _intersect(kind, old, new)
        excluded = dict(self.excluded)
        for kind, new in extension.excluded.items():
            excluded[kind] = tuple(dict.fromkeys((*excluded.get(kind, ()), *new)))
        return NameConstraints(permitted, excluded)


@dataclass(frozen=True, slots=True)
class NameViolation:
    """One name that RFC 5280 section 6.1.3(b) or (c) rejects, and which of the two."""

    name: GeneralName
    reason: str  # "not_permitted" (step b) or "excluded" (step c)


def _ia5(payload: bytes | None, what: str) -> str:
    if payload is None:
        raise MalformedExtension(f"{what} is not a primitive string")
    try:
        return payload.decode("ascii")
    except UnicodeDecodeError as exc:
        raise MalformedExtension(f"{what} is not IA5String (ASCII): {exc}") from exc


def parse_general_name(node: asn1core.Node) -> GeneralName:
    """RFC 5280 section 4.2.1.6's GeneralName CHOICE."""
    if node.tag.tag_class is not asn1core.TagClass.context or node.tag.number not in _KINDS:
        raise MalformedExtension(f"not a GeneralName choice: tag {node.tag!r}")
    kind = _KINDS[node.tag.number]
    if kind in ("rfc822Name", "dNSName", "uniformResourceIdentifier"):
        return GeneralName(kind, _ia5(node.payload, kind))
    if kind == "iPAddress":
        if node.payload is None:
            raise MalformedExtension("iPAddress is not an OCTET STRING")
        return GeneralName(kind, node.payload)
    if kind == "directoryName":
        if not node.constructed or len(node.children) != 1:
            raise MalformedExtension("directoryName is an explicitly tagged Name")
        try:
            return GeneralName(kind, asn1core.parse_name(node.children[0]))
        except asn1core.Asn1Error as exc:
            raise MalformedExtension(f"directoryName is not a Name: {exc}") from exc
    if kind == "registeredID":
        if node.payload is None:
            raise MalformedExtension("registeredID is not an OBJECT IDENTIFIER")
        return GeneralName(kind, ".".join(str(a) for a in asn1core.decode_oid(node.payload)))
    if kind == "otherName":
        mailbox = _smtp_utf8_mailbox(node)
        if mailbox is not None:
            return GeneralName("SmtpUTF8Mailbox", mailbox)
    return GeneralName(kind, node.raw)


def _smtp_utf8_mailbox(node: asn1core.Node) -> str | None:
    """RFC 9598 section 3's SmtpUTF8Mailbox out of an otherName, or None for another type-id."""
    if not node.constructed or len(node.children) != 2:
        return None  # not a well-formed otherName: kept opaque like every unevaluated form
    type_id, wrapped = node.children
    if (
        not type_id.tag.is_universal()
        or type_id.tag.number != 6
        or type_id.payload is None
        or asn1core.decode_oid(type_id.payload) != ID_ON_SMTP_UTF8_MAILBOX
    ):
        return None
    what = "SmtpUTF8Mailbox"
    if (
        wrapped.tag.tag_class is not asn1core.TagClass.context
        or wrapped.tag.number != 0
        or len(wrapped.children) != 1
    ):
        raise MalformedExtension(f"{what} is an explicitly tagged UTF8String")
    text = wrapped.children[0]
    if not text.tag.is_universal() or text.tag.number != _UTF8_STRING or text.payload is None:
        raise MalformedExtension(f"{what} is a UTF8String")
    try:
        value = text.payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MalformedExtension(f"{what} is not UTF-8: {exc}") from exc
    if value.startswith("\ufeff"):
        raise MalformedExtension(f"{what} carries a byte order mark (RFC 9598 sec. 3)")
    local, at, host = value.rpartition("@")
    if not at or not local or not host:
        raise MalformedExtension(f"{what} {value!r} is not local-part@domain")
    if not host.isascii():
        raise MalformedExtension(f"{what} domain {host!r} is not in A-label form (RFC 9598 sec. 3)")
    return value


def _sequence(ext: asn1core.Extension, what: str) -> asn1core.Node:
    try:
        node, end = asn1core.decode(ext.value, der=True)
    except asn1core.Asn1Error as exc:
        raise MalformedExtension(f"{what} is not DER: {exc}") from exc
    if end != len(ext.value) or not node.tag.is_universal() or node.tag.number != 16:
        raise MalformedExtension(f"{what} is not a single SEQUENCE")
    return node


def parse_subject_alt_name(ext: asn1core.Extension | None) -> tuple[GeneralName, ...] | None:
    """RFC 5280 section 4.2.1.6: `GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName`."""
    if ext is None:
        return None
    node = _sequence(ext, "subjectAltName")
    if not node.children:
        raise MalformedExtension("subjectAltName is empty; GeneralNames has at least one name")
    return tuple(parse_general_name(child) for child in node.children)


def _base_distance(node: asn1core.Node, what: str) -> int:
    if not node.payload:
        raise MalformedExtension(f"{what} is not an INTEGER")
    value = int.from_bytes(node.payload, "big", signed=True)
    if value < 0:
        raise MalformedExtension(f"{what} is negative; BaseDistance is INTEGER (0..MAX)")
    return value


def _subtrees(node: asn1core.Node) -> dict[str, list[Subtree]]:
    if not node.children:
        raise MalformedExtension("GeneralSubtrees has at least one GeneralSubtree")
    out: dict[str, list[Subtree]] = {}
    for item in node.children:
        if not item.tag.is_universal() or item.tag.number != 16 or not item.children:
            raise MalformedExtension("a GeneralSubtree is a non-empty SEQUENCE")
        base = parse_general_name(item.children[0])
        if isinstance(base.value, str):
            _refuse_malformed(base.kind, base.value)
        minimum, maximum = 0, None
        for extra in item.children[1:]:
            if extra.tag.tag_class is asn1core.TagClass.context and extra.tag.number == 0:
                minimum = _base_distance(extra, "minimum")
            elif extra.tag.tag_class is asn1core.TagClass.context and extra.tag.number == 1:
                maximum = _base_distance(extra, "maximum")
            else:
                raise MalformedExtension("a GeneralSubtree has an unexpected field")
        if base.kind == "iPAddress" and len(base.value) not in (8, 32):  # type: ignore[arg-type]
            raise MalformedExtension(
                "an iPAddress constraint is 8 or 32 octets: address and mask (RFC 5280 sec. 4.2.1.10)"
            )
        # RFC 9598 sec. 6: SmtpUTF8Mailbox has no constraint list of its own; its constraints are the
        # rfc822Name ones, so a base written as that otherName is filed where names are looked up.
        out.setdefault(_CONSTRAINT_KIND.get(base.kind, base.kind), []).append(
            Subtree(base, minimum, maximum)
        )
    return out


def parse_name_constraints(ext: asn1core.Extension | None) -> NameConstraints | None:
    """RFC 5280 section 4.2.1.10. At least one of the two subtree fields must be present."""
    if ext is None:
        return None
    node = _sequence(ext, "nameConstraints")
    permitted: dict[str, tuple[Subtree, ...]] = {}
    excluded: dict[str, tuple[Subtree, ...]] = {}
    seen = 0
    for child in node.children:
        if child.tag.tag_class is asn1core.TagClass.context and child.tag.number == 0 and seen == 0:
            permitted = {k: tuple(v) for k, v in _subtrees(child).items()}
            seen = 1
        elif (
            child.tag.tag_class is asn1core.TagClass.context and child.tag.number == 1 and seen < 2
        ):
            excluded = {k: tuple(v) for k, v in _subtrees(child).items()}
            seen = 2
        else:
            raise MalformedExtension("nameConstraints has an unexpected or misordered field")
    if not seen:
        raise MalformedExtension(
            "nameConstraints is an empty sequence, which RFC 5280 section 4.2.1.10 forbids"
        )
    return NameConstraints(permitted, excluded)


def mailbox_domain_form(domain: str) -> str:
    """The comparison form of an email domain (RFC 9598 section 5, setup of the domain part).

    Every label with a non-ASCII character (a U-label) becomes an A-label (RFC 5891 section 5.5),
    every A-label is checked as one (RFC 5890 section 2.3.2.1) and the NR-LDH and A-labels are lowercased.
    A leading "." (a name-constraint base, RFC 5280 section 4.2.1.10) is kept. A domain with neither a
    non-ASCII character nor an `xn--` label is only lowercased. Raises `MalformedExtension` for an
    invalid label or a name over the IDNA limits.
    """
    dotted = domain.startswith(".")
    body = domain[1:] if dotted else domain
    kinds = {idnawire.classify(label) for label in body.split(".")}
    if idnawire.LabelKind.UNICODE in kinds or idnawire.LabelKind.XN in kinds:
        try:
            body = idnawire.to_ascii(body, idnawire.Mode.LOOKUP, strict_ldh=False)
        except idnawire.IdnaError as exc:
            raise MalformedExtension(f"email domain {domain!r} is not IDNA2008: {exc}") from exc
    body = body.lower()
    return "." + body if dotted else body


def mailbox_comparison_form(address: str) -> str:
    """`local@domain` with the domain in `mailbox_domain_form` and the local part untouched.

    RFC 9598 section 5: the local part "MUST NOT be transformed in any way, such as by doing case folding
    or normalization of any kind"; the comparison is then octet for octet.
    """
    local, at, host = address.rpartition("@")
    if not at or not local or not host:
        raise MalformedExtension(f"mailbox {address!r} is not local-part@domain")
    return f"{local}@{mailbox_domain_form(host)}"


def mailboxes_equivalent(first: str, second: str) -> bool:
    """RFC 9598 section 5: two mailboxes match when their comparison forms are octet-for-octet equal.

    An SmtpUTF8Mailbox (non-ASCII local part) and an rfc822Name (ASCII local part) therefore never match.
    """
    return mailbox_comparison_form(first) == mailbox_comparison_form(second)


# --- comparison -----------------------------------------------------------------------------


def _refuse_malformed(kind: str, value: str) -> None:
    """Refuse a dNSName or URI whose spelling a textual comparison would misjudge.

    Both are refused rather than normalised. A dNSName is "preferred name syntax" (RFC 5280 sec.
    4.2.1.6, RFC 1034 sec. 3.5), which has no trailing dot, and `www.example.com.` compared as text
    escapes an exclusion of `example.com`. A URI is RFC 3986 syntax, which has no backslash, space or
    control character, and a parser that reads a backslash as a path separator takes a different
    host than the text after the last `@`. A caller that wants either form compared strips it first.
    """
    if kind == "dNSName":
        if value.endswith("."):
            raise MalformedExtension(
                f"dNSName {value!r} has a trailing dot, which preferred name syntax does not "
                "allow (RFC 5280 sec. 4.2.1.6)"
            )
        bad = next((c for c in value if c == "\\" or c <= " " or ord(c) == 0x7F), None)
        if bad is not None:
            raise MalformedExtension(
                f"dNSName {value!r} contains {bad!r}, which preferred name syntax does not allow "
                "(RFC 5280 sec. 4.2.1.6)"
            )
    elif kind == "uniformResourceIdentifier":
        bad = next((c for c in value if c == "\\" or c <= " " or ord(c) == 0x7F), None)
        if bad is not None:
            raise MalformedExtension(
                f"URI {value!r} contains {bad!r}, which RFC 3986 sec. 2 does not allow"
            )


def _refuse_malformed_mailbox_host(mailbox: str, host: str) -> None:
    """Refuse a mailbox whose host is not a domain, as `_refuse_malformed` does for a dNSName.

    The host of a mailbox is compared as text (RFC 5280 sec. 4.2.1.10, RFC 9598 sec. 6), so
    `bob@example.com.` would escape an exclusion of `example.com` and `bob@www.example.com.` one of
    `.example.com`. An empty label (a leading, trailing or doubled dot), a space or other control
    character, and a backslash are not part of a domain (RFC 5321 sec. 4.1.2); an address literal in
    brackets is left to the comparison, where it matches no domain constraint.
    """
    if host.startswith("["):
        return
    if "" in host.split(".") or any(c == "\\" or c <= " " or ord(c) == 0x7F for c in host):
        raise MalformedExtension(
            f"mailbox {mailbox!r} has a host that is not a domain "
            "(an empty label, a space or a backslash; RFC 5321 sec. 4.1.2)"
        )


def _domain_component_form(value: str) -> str:
    """One domainComponent value for comparison under a directoryName constraint: a U-label becomes its
    A-label. RFC 9549 section 2.4 makes conversion the writer's duty (the value is an IA5String); reading
    a non-conforming U-label this way is pkix's decision.

    An all-ASCII value is returned unchanged. A value with a non-ASCII character must be a single valid
    IDNA 2008 U-label ("Each domainComponent attribute represents a single label"); anything else is
    `MalformedExtension`, because there is no A-label to compare it as.
    """
    if value.isascii():
        return value
    if "." in value:
        raise MalformedExtension(
            f"domainComponent {value!r} holds more than one label; each domainComponent "
            "attribute represents a single label (RFC 9549 sec. 2.4)"
        )
    try:
        return idnawire.to_a_label(value, idnawire.Mode.LOOKUP)
    except idnawire.IdnaError as exc:
        raise MalformedExtension(
            f"domainComponent {value!r} is not an IDNA 2008 U-label, so it has no A-label "
            f"to compare (RFC 9549 sec. 2.4): {exc}"
        ) from exc


def _directory_comparison_form(name: asn1core.Name) -> asn1core.Name:
    """`name` with every non-ASCII domainComponent value in A-label form (RFC 9549 section 2.4).

    The name itself is returned when no attribute changes, so ASCII names reach `asn1core` untouched.
    """
    if not any(
        attribute.oid == DOMAIN_COMPONENT and not attribute.value.isascii()
        for rdn in name.rdnsets
        for attribute in rdn
    ):
        return name
    rdnsets = tuple(
        tuple(
            asn1core.Attribute(
                attribute.oid, _domain_component_form(attribute.value), attribute.kind
            )
            if attribute.oid == DOMAIN_COMPONENT
            else attribute
            for attribute in rdn
        )
        for rdn in name.rdnsets
    )
    return asn1core.Name(rdnsets=rdnsets, raw=b"")


def _directory_within(name: asn1core.Name, base: asn1core.Name) -> bool:
    """RFC 5280 section 7.1's subtree rule after the domainComponent conversion of RFC 9549 sec. 2.4."""
    return asn1core.within(_directory_comparison_form(name), _directory_comparison_form(base))


def _is_dotted(base: str) -> bool:
    return base.startswith(".")


def _dns_within(name: str, base: str) -> bool:
    name, base = name.lower(), base.lower()
    if not base:
        return True
    if _is_dotted(base):
        return name.endswith(base)
    return name == base or name.endswith("." + base)


def _host_within(host: str, base: str) -> bool:
    """URI hosts and mailbox hosts: a bare base names one host, a dotted base names its domain."""
    host, base = host.lower(), base.lower()
    if not base:
        return True
    if _is_dotted(base):
        return host.endswith(base)
    return host == base


def _uri_host(uri: str) -> str | None:
    """The host of a URI if it is a fully qualified domain name, else None (RFC 5280 sec. 4.2.1.10).

    None covers every case the section says to reject: no authority, or an authority whose host is
    an IP address (including a bracketed IPv6 literal).
    """
    scheme, colon, rest = uri.partition(":")
    if not colon or not scheme or not rest.startswith("//"):
        return None
    authority = rest[2:]
    for stop in "/?#":
        authority = authority.split(stop, 1)[0]
    host = authority.rpartition("@")[2]
    if host.startswith("["):
        return None
    head, colon, port = host.rpartition(":")
    if colon and (port.isdigit() or not port):
        host = head
    if not host:
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return None
    if host.replace(".", "").isdigit():
        return None
    return host


def _mask_ok(base: bytes) -> tuple[bytes, bytes]:
    half = len(base) // 2
    return base[:half], base[half:]


def _ip_within(address: bytes, base: bytes) -> bool:
    network, mask = _mask_ok(base)
    if len(address) != len(network):
        return False  # a different address family is not in the subtree
    return all((a & m) == (n & m) for a, n, m in zip(address, network, mask, strict=True))


def _subset(kind: str, inner: Subtree, outer: Subtree) -> bool:
    """Whether every name `inner` admits is admitted by `outer` (for the intersection of 6.1.4(g))."""
    a, b = inner.base.value, outer.base.value
    if kind == "directoryName":
        return _directory_within(a, b)  # type: ignore[arg-type]
    if kind == "iPAddress":
        na, ma = _mask_ok(a)  # type: ignore[arg-type]
        nb, mb = _mask_ok(b)  # type: ignore[arg-type]
        if len(na) != len(nb):
            return False
        wider = all((x & y) == y for x, y in zip(ma, mb, strict=True))
        return wider and _ip_within(na, b)  # type: ignore[arg-type]
    if not isinstance(a, str) or not isinstance(b, str):
        raise TypeError(f"{kind} subtrees hold strings")
    a, b = a.lower(), b.lower()
    if kind == "dNSName":
        if not b:
            return True
        if _is_dotted(b):
            return a.endswith(b)
        return a.lstrip(".") == b or a.lstrip(".").endswith("." + b)
    if not b:
        return True
    if _is_dotted(b):
        return a.endswith(b)
    return a == b and not _is_dotted(a)


def _intersect(
    kind: str, old: tuple[Subtree, ...], new: tuple[Subtree, ...]
) -> tuple[Subtree, ...]:
    if kind not in _SUPPORTED:
        return tuple(dict.fromkeys((*old, *new)))  # not evaluated; a name of this kind is refused
    kept = [n for n in new if any(_subset(kind, n, o) for o in old)]
    kept += [o for o in old if any(_subset(kind, o, n) for n in new)]
    return tuple(dict.fromkeys(kept))


def _within(name: GeneralName, subtree: Subtree) -> bool:
    kind, value, base = name.kind, name.value, subtree.base.value
    if kind == "directoryName":
        return _directory_within(value, base)  # type: ignore[arg-type]
    if kind == "iPAddress":
        if len(value) not in (4, 16):  # type: ignore[arg-type]
            raise MalformedExtension("an iPAddress name is 4 or 16 octets (RFC 5280 sec. 4.2.1.6)")
        return _ip_within(value, base)  # type: ignore[arg-type]
    if not isinstance(value, str) or not isinstance(base, str):
        raise TypeError(f"{kind} names and subtrees hold strings")
    _refuse_malformed(kind, value)
    if kind == "dNSName":
        return _dns_within(value, base)
    if kind in ("rfc822Name", "SmtpUTF8Mailbox"):
        if "@" in base:
            raise UnsupportedConstraint(
                "a mailbox name constraint (RFC 9549 sec. 2.2 removed them from RFC 5280 sec. 4.2.1.10)"
            )
        local, at, host = value.rpartition("@")
        if not at or not local or not host:
            raise MalformedExtension(f"rfc822Name {value!r} is not local-part@host")
        _refuse_malformed_mailbox_host(value, host)
        return _host_within(mailbox_domain_form(host), mailbox_domain_form(base))
    # uniformResourceIdentifier
    host_name = _uri_host(value)
    if host_name is None:
        return False  # sec. 4.2.1.10: such a URI under a URI constraint is rejected
    return _host_within(host_name, base)


def constraint_holds(
    name: GeneralName, constraints: NameConstraints, at_issuance: bool = False
) -> bool:
    """RFC 5280 sec. 6.1.3(b) and (c) for one name: permitted somewhere, and excluded nowhere.

    `at_issuance` is the exception the section gives self-issued certificates: "If certificate i is
    self-issued and it is not the final certificate in the path, skip this step". A caller that knows
    the certificate is such an intermediate passes True and gets True without a comparison.

    A name form with no constraint of its kind is acceptable ("Restrictions apply only when the
    specified name form is present"). Raises `UnsupportedConstraint` when a constraint covers a form
    this module does not evaluate, or carries a minimum or maximum that is not 0 and absent, because
    section 4.2.1.10 requires processing those or rejecting the certificate.
    """
    if at_issuance:
        return True
    kind = _CONSTRAINT_KIND.get(name.kind, name.kind)
    permitted = constraints.permitted.get(kind)
    excluded = constraints.excluded.get(kind, ())
    if permitted is None and not excluded:
        return True
    if kind not in _SUPPORTED:
        raise UnsupportedConstraint(
            f"a name constraint covers {kind}, which pkix does not evaluate"
        )
    for subtree in (*excluded, *(permitted or ())):
        if subtree.minimum != 0 or subtree.maximum is not None:
            raise UnsupportedConstraint(
                "a name constraint has a minimum other than 0 or a maximum "
                "(RFC 5280 sec. 4.2.1.10 requires minimum 0 and maximum absent)"
            )
    if any(_within(name, s) for s in excluded):
        return False
    return permitted is None or any(_within(name, s) for s in permitted)


def certificate_names(
    certificate: asn1core.Certificate, constraints: NameConstraints
) -> list[GeneralName]:
    """The names sections 4.2.1.10 and 6.1.3(b) apply constraints to.

    The subject distinguished name when non-empty; every subjectAltName entry; and, when the
    certificate has no subjectAltName and rfc822Name is constrained, each emailAddress attribute of
    the subject ("the rfc822Name constraint MUST be applied to the attribute of type emailAddress").
    """
    names: list[GeneralName] = []
    if certificate.subject.rdnsets:
        names.append(GeneralName("directoryName", certificate.subject))
    alt = parse_subject_alt_name(certificate.extension(SUBJECT_ALT_NAME))
    if alt is not None:
        names.extend(alt)
    elif "rfc822Name" in constraints.permitted or "rfc822Name" in constraints.excluded:
        for rdn in certificate.subject.rdnsets:
            names.extend(
                GeneralName("rfc822Name", attribute.value)
                for attribute in rdn
                if attribute.oid == EMAIL_ADDRESS
            )
    return names


def check_certificate(
    certificate: asn1core.Certificate, constraints: NameConstraints, *, final: bool
) -> tuple[NameViolation, ...]:
    """RFC 5280 sec. 6.1.3(b) and (c) for one certificate of a path; empty means both steps hold.

    `final` says it is the last certificate of the path, the one self-issued certificates are not
    exempt for. The two steps are told apart in each violation's `reason`.
    """
    if certificate.self_issued and not final:
        return ()
    found: list[NameViolation] = []
    for name in certificate_names(certificate, constraints):
        if constraint_holds(name, constraints):
            continue
        in_excluded = any(
            _within(name, s)
            for s in constraints.excluded.get(_CONSTRAINT_KIND.get(name.kind, name.kind), ())
        )
        found.append(NameViolation(name, "excluded" if in_excluded else "not_permitted"))
    return tuple(found)
