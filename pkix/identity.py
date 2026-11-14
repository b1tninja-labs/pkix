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
* No Common Name fallback, no other subject attribute, no rfc822Name or URI fallback.

Decisions where the document is silent, also in docs/rfc-map.md:

* A lone `*` is not a usable wildcard: at least `min_suffix_labels` labels (default 1) must stand to the
  right of it. The document leaves public suffixes out of scope (section 7.1: "Protection against a
  wildcard that identifies a public suffix ... is beyond the scope of this document"), so `*.com` is not
  refused by default; a caller with a public suffix list raises `min_suffix_labels` or checks it itself.
* One trailing dot on the reference ("example.com.") is the absolute spelling of the same FQDN and is
  removed. A presented identifier with an empty label, trailing dot included, is invalid and ignored.
* The labels of a reference must be letters, digits and hyphen once converted ("preferred name syntax",
  section 6.3), which also keeps `*`, `/`, `:` and whitespace out of a reference. An underscore is refused.
* Application service types (SRV-ID and URI-ID, sections 6.2 and 6.5) are not matched here: row
  `identity.srv_uri`.

The certificate's own validity, its chain and its revocation are `pkix.result.validate`'s; this module
decides one question only, and a caller must ask both.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

import asn1core
import idnawire

from .errors import InvalidReferenceIdentifier, MalformedCertificate, MalformedExtension
from .extensions import duplicate_extension
from .names import SUBJECT_ALT_NAME, GeneralName, parse_subject_alt_name

__all__ = [
    "IdentityMatch",
    "IgnoredIdentifier",
    "ReferenceIdentifier",
    "dns_id_matches",
    "matches_service_identity",
    "reference_identifier",
    "verify_service_identity",
]

_LDH = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
_MAX_NAME_OCTETS = 253
_MAX_LABEL_OCTETS = 63


@dataclass(frozen=True, slots=True)
class ReferenceIdentifier:
    """A reference identifier (RFC 9525 section 1.5): `kind` is "DNS-ID" or "IP-ID".

    `value` is the A-label, lowercase DNS name or the textual IP address. `packed` holds the 4 or 16
    octets of an IP-ID and is empty for a DNS-ID.
    """

    kind: str
    value: str
    packed: bytes = b""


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
        return asn1core.parse_certificate(certificate)
    except asn1core.Asn1Error as exc:
        raise MalformedCertificate(f"not a DER certificate: {exc}") from exc


def verify_service_identity(
    certificate: asn1core.Certificate | bytes,
    host: str,
    *,
    wildcards: bool = True,
    min_suffix_labels: int = 1,
) -> IdentityMatch:
    """Check that `certificate` presents an identifier matching `host` (RFC 9525 section 6).

    Only the subjectAltName extension is read. A subjectAltName that does not decode, or a certificate
    without one, is a mismatch (`reason` says which), never an error and never a fallback to the subject.
    Raises `InvalidReferenceIdentifier` for a bad `host` and `MalformedCertificate` for bytes that are
    not a certificate.
    """
    reference = reference_identifier(host)
    cert = _certificate(certificate)
    repeated = duplicate_extension(cert.extensions)
    if repeated is not None:
        return IdentityMatch(
            False,
            reference,
            None,
            (),
            f"the certificate has more than one instance of extension {repeated} (RFC 5280 sec. 4.2)",
        )
    extension = cert.extension(SUBJECT_ALT_NAME)
    if extension is None:
        return IdentityMatch(False, reference, None, (), "the certificate has no subjectAltName")
    try:
        names = parse_subject_alt_name(extension) or ()
    except MalformedExtension as exc:
        return IdentityMatch(
            False, reference, None, (), f"the subjectAltName does not decode: {exc}"
        )
    ignored: list[IgnoredIdentifier] = []
    for name in names:
        if reference.kind == "IP-ID":
            if name.kind == "iPAddress" and isinstance(name.value, bytes):
                if name.value == reference.packed:
                    return IdentityMatch(True, reference, name, tuple(ignored))
                if len(name.value) not in (4, 16):
                    ignored.append(
                        IgnoredIdentifier("IP-ID", name.value, "not a 4 or 16 octet address")
                    )
            continue
        if name.kind != "dNSName" or not isinstance(name.value, str):
            continue
        lowered = name.value.lower()
        if "*" in lowered:
            problem = (None if wildcards else "wildcards are turned off") or _wildcard_problem(
                lowered, min_suffix_labels
            )
            if problem is not None:
                ignored.append(IgnoredIdentifier("DNS-ID", name.value, problem))
                continue
        if dns_id_matches(
            name.value, reference.value, wildcards=wildcards, min_suffix_labels=min_suffix_labels
        ):
            return IdentityMatch(True, reference, name, tuple(ignored))
    return IdentityMatch(
        False,
        reference,
        None,
        tuple(ignored),
        f"no {reference.kind} of the subjectAltName matches {reference.value!r}",
    )


def matches_service_identity(
    certificate: asn1core.Certificate | bytes,
    host: str,
    *,
    wildcards: bool = True,
    min_suffix_labels: int = 1,
) -> bool:
    """`verify_service_identity(...).matched`, the shape `tlswire.PkixAuthenticator` takes as a matcher."""
    return verify_service_identity(
        certificate, host, wildcards=wildcards, min_suffix_labels=min_suffix_labels
    ).matched
