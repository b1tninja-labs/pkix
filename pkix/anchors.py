"""trust anchor selection, including name restrictions and certificates only sets (RFC 5280
sec. 6.1).

A trust anchor is not "a certificate you trust"; sec. 6.1.1(d) names four things -- the trusted
issuer name, the trusted public key algorithm, the trusted public key, and optionally that
algorithm's parameters -- and offers a certificate as one way of supplying them. The distinction
bites where implementations get it wrong: the trusted issuer name comes from the *subject*, and
the key algorithm comes from the *subjectPublicKeyInfo*, and neither is the field a caller would
reach for first.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass

import asn1core
import sigwire.verify

from . import _algorithms as alg
from . import names
from .errors import MalformedCertificate, PkixError
from .extensions import (
    ANY_POLICY,
    BASIC_CONSTRAINTS,
    CERTIFICATE_POLICIES,
    INHIBIT_ANY_POLICY,
    POLICY_CONSTRAINTS,
    parse_basic_constraints,
    parse_certificate_policies,
    parse_inhibit_any_policy,
    parse_policy_constraints,
    require_unique_extensions,
)
from .validity import SignatureResult, check_signature_with_spki

__all__ = [
    "AnchorControls",
    "Subtree",
    "TrustAnchor",
    "anchor_controls",
    "anchor_name_constraints",
    "load_anchor",
]

# sec. 6.1.1(h) gives a set of subtree roots "for each name type (e.g., X.500 distinguished
# names, email addresses, or IP addresses)". Spelled the way GeneralName spells them, so a
# caller that reads the extension later sees the same words.
DIRECTORY_NAME = "directoryName"
RFC822_NAME = "rfc822Name"
IP_ADDRESS = "IPAddress"

_PREFIXES = {"dn": DIRECTORY_NAME, "email": RFC822_NAME, "ip": IP_ADDRESS}


@dataclass(frozen=True)
class Subtree:
    """One permitted-subtree root of sec. 6.1.1(h), kept with the name type it belongs to.

    The name type is not decoration. A string that means a mailbox under one name type must not
    be compared against distinguished names under another.
    """

    name_type: str
    base: str


@dataclass(frozen=True)
class TrustAnchor:
    """The trust anchor information sec. 6.1.1(d) asks the path processing logic for.

    Fields are commented with the numbering the section uses, so checking this code against the
    document does not require translating between two sets of names. Everything here was read by
    `asn1core`, and every byte string is a slice of the document that arrived.
    """

    #: (1) the trusted issuer name: the certificate's subject, not its issuer. Equality on it is
    #: the RFC 5280 section 7.1 match, so spelling differences do not make two names differ.
    issuer: asn1core.Name
    #: (2) the trusted public key algorithm, as the dotted OID the SPKI carries.
    algorithm: str
    #: (3) the trusted public key: the subjectPublicKey octets, without the BIT STRING's
    #: unused-bits octet. `spki` is the whole stored SubjectPublicKeyInfo.
    public_key: bytes
    #: (4) the algorithm parameters as the stored TLV, when the algorithm has any. NULL and absent
    #: both read as None, because an RSA SPKI's NULL carries nothing a verifier needs.
    parameters: bytes | None
    #: The stored SubjectPublicKeyInfo TLV: what `verify` checks signatures against.
    spki: bytes
    #: The certificate the anchor was loaded from, and its stored tbsCertificate.
    certificate: bytes | None
    tbs: bytes | None
    #: Whether the certificate's issuer and subject names match (RFC 5280 section 3.3, section
    #: 7.1 comparison). Recorded, never required: sec. 6.1.1 permits a self-signed certificate,
    #: it does not demand one, and a cross-certificate is a legal anchor.
    self_issued: bool
    #: Whether it is self-issued and its signature verifies under its own key, checked with the
    #: legacy signature policy because a root's age is a fact to record, not a reason to refuse
    #: to load it. False also when the algorithm is one pkix cannot verify yet; `verify` says why.
    self_signed: bool
    #: initial-permitted-subtrees, sec. 6.1.1(h).
    permitted_subtrees: tuple[Subtree, ...] = ()

    def verify(
        self,
        certificate: bytes | asn1core.Certificate,
        *,
        policy: sigwire.verify.Policy = sigwire.verify.DEFAULT,
    ) -> SignatureResult:
        """Check that `certificate` was signed by this anchor's key (RFC 5280 section 6.1.3 (a)(1)).

        Raises what `validity.check_signature` raises. Until the anchor's key algorithm is one pkix
        verifies, that is `SignatureUnsupported`, loudly, and never a quiet pass.
        """
        return check_signature_with_spki(certificate, self.spki, policy=policy)


def _permitted_subtree(restriction: str) -> Subtree:
    """Resolve one restriction string to a name type, or refuse.

    The guess exists because the argument is a single string while sec. 6.1.1(h) is not: it
    wants a set per name type. Where the text says which type it means, that wins. Where it
    could be two, the caller is asked, because applying a subtree to the wrong name type
    quietly constrains either nothing or everything.
    """
    text = restriction.strip()
    if not text:
        raise ValueError("an empty name restriction restricts nothing")
    head, sep, tail = text.partition(":")
    if sep and head.lower() in _PREFIXES:
        if not tail.strip():
            raise ValueError(f"name restriction {restriction!r} gives a type but no name")
        return Subtree(_PREFIXES[head.lower()], tail.strip())
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        pass
    else:
        return Subtree(IP_ADDRESS, text)
    if "@" in text:
        if " " in text:
            raise ValueError(f"cannot tell which name type {restriction!r} is")
        return Subtree(RFC822_NAME, text)
    if "=" in text:
        return Subtree(DIRECTORY_NAME, text)
    raise ValueError(
        f"cannot tell which name type {restriction!r} is: sec. 6.1.1(h) names X.500 "
        "distinguished names, email addresses and IP addresses, so say which one this is "
        "with a dn:, email: or ip: prefix"
    )


def load_anchor(cert_der: bytes, name_restriction: str | None = None) -> TrustAnchor:
    """Build the trust anchor information of RFC 5280 sec. 6.1 from a certificate.

    The trusted issuer name is the certificate's subject, and the algorithm and key come from
    its subjectPublicKeyInfo, both because sec. 6.1.1(d) says so and because neither is the
    field a caller would grab first.

    The certificate is not validated here, and must not be. Sec. 6.1.1 makes the anchor trusted
    by how it was delivered -- "some trustworthy out-of-band procedure" -- and the path
    algorithm applies none of its checks to the anchor itself. A caller who wants to know
    whether the anchor is a root or a cross-certificate reads `self_signed`.

    `name_restriction`, when given, becomes one permitted-subtree root of sec. 6.1.1(h); see
    `_permitted_subtree` for how its name type is decided.
    """
    raw = bytes(cert_der)
    try:
        certificate = asn1core.parse_certificate(raw)
    except asn1core.Asn1Error as exc:
        raise MalformedCertificate(f"not a DER certificate: {exc}") from exc

    spki = certificate.subject_public_key_info
    try:
        algorithm, key_octets = alg.split_spki(spki)
    except PkixError as exc:
        raise MalformedCertificate(f"not a usable subjectPublicKeyInfo: {exc}") from exc
    parameters = algorithm.parameters
    parameter_bytes = None if parameters is None or alg.is_null(parameters) else parameters.raw

    subtrees: tuple[Subtree, ...] = ()
    if name_restriction is not None:
        subtrees = (_permitted_subtree(name_restriction),)
        _subtree_roots(
            subtrees
        )  # a restriction that cannot be applied is refused here, not ignored

    self_issued = certificate.self_issued
    self_signed = False
    if self_issued:
        try:
            check_signature_with_spki(certificate, spki, policy=sigwire.verify.LEGACY)
        except PkixError:
            self_signed = False
        else:
            self_signed = True

    return TrustAnchor(
        issuer=certificate.subject,
        algorithm=algorithm.oid,
        public_key=key_octets,
        parameters=parameter_bytes,
        spki=spki,
        certificate=raw,
        tbs=certificate.tbs_certificate,
        self_issued=self_issued,
        self_signed=self_signed,
        permitted_subtrees=subtrees,
    )


_ATTRIBUTE_TYPES = {name.upper(): oid for oid, name in asn1core.SHORT_NAMES.items()} | {
    "EMAILADDRESS": (1, 2, 840, 113549, 1, 9, 1)
}
_BACKSLASH = "\\"
_HEX = "0123456789abcdefABCDEF"


def _split(text: str, separator: str) -> list[str]:
    """Split on a separator that is not backslash-escaped, keeping the escapes for `_unescape`."""
    parts: list[str] = []
    current: list[str] = []
    escaped = False
    for char in text:
        if escaped:
            current.append(char)
            escaped = False
        elif char == _BACKSLASH:
            current.append(char)
            escaped = True
        elif char == separator:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    if escaped:
        raise ValueError("it ends in a lone backslash")
    parts.append("".join(current))
    return parts


def _unescape(value: str) -> str:
    """RFC 4514 sec. 3 escapes: a backslash before a special character, or before two hex digits."""
    raw = bytearray()
    index = 0
    while index < len(value):
        char = value[index]
        if char != _BACKSLASH:
            raw += char.encode()
            index += 1
            continue
        pair = value[index + 1 : index + 3]
        if len(pair) == 2 and all(c in _HEX for c in pair):
            raw.append(int(pair, 16))
            index += 3
        else:
            raw += value[index + 1].encode()
            index += 2
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("a value is not UTF-8 after unescaping") from exc


def _distinguished_name(text: str) -> asn1core.Name:
    """An RFC 4514 string as a `Name` for subtree comparison, or ValueError.

    The string is most specific first, so the RDNs are reversed into the encoding order `asn1core`
    holds. Types are the RFC 4514 descriptors `asn1core` knows, `emailAddress`, or a dotted OID; a
    `#`-prefixed hex value is refused, since there is no string to compare.
    """
    rdns: list[tuple[asn1core.Attribute, ...]] = []
    try:
        for rdn_text in _split(text, ","):
            attributes: list[asn1core.Attribute] = []
            for pair in _split(rdn_text, "+"):
                type_text, equals, value_text = pair.partition("=")
                type_text = type_text.strip()
                if not equals or not type_text:
                    raise ValueError(f"{pair!r} is not type=value")
                if type_text.upper() in _ATTRIBUTE_TYPES:
                    oid = _ATTRIBUTE_TYPES[type_text.upper()]
                elif all(part.isdigit() for part in type_text.split(".")):
                    oid = tuple(int(part) for part in type_text.split("."))
                else:
                    raise ValueError(f"attribute type {type_text!r} is not known")
                value_text = value_text.strip()
                if value_text.startswith("#"):
                    raise ValueError("a #-prefixed hex value cannot be compared as a string")
                attributes.append(asn1core.Attribute(oid, _unescape(value_text), "utf8String"))
            rdns.append(tuple(attributes))
    except ValueError as exc:
        raise ValueError(
            f"{text!r} is not a distinguished name this restriction can use (RFC 4514 string): {exc}"
        ) from exc
    return asn1core.Name(tuple(reversed(rdns)), b"")


def _subtree_roots(subtrees: Sequence[Subtree]) -> dict[str, tuple[names.Subtree, ...]]:
    """`Subtree` restrictions as the `names` subtrees the path walk compares, or ValueError."""
    out: dict[str, list[names.Subtree]] = {}
    for subtree in subtrees:
        general: names.GeneralName
        if subtree.name_type == DIRECTORY_NAME:
            general = names.GeneralName(DIRECTORY_NAME, _distinguished_name(subtree.base))
        elif subtree.name_type == RFC822_NAME:
            general = names.GeneralName(RFC822_NAME, subtree.base)
        elif subtree.name_type == IP_ADDRESS:
            try:
                network = ipaddress.ip_network(subtree.base, strict=False)
            except ValueError as exc:
                raise ValueError(
                    f"ip restriction {subtree.base!r} is not a network: {exc}"
                ) from exc
            address = network.network_address.packed + network.netmask.packed
            # `names` spells the GeneralName choice "iPAddress"; this module's "IPAddress" is the
            # caller-facing spelling, and a subtree filed under it would constrain nothing.
            general = names.GeneralName("iPAddress", address)
        else:
            raise ValueError(f"name type {subtree.name_type!r} has no comparison")
        out.setdefault(general.kind, []).append(names.Subtree(general))
    return {kind: tuple(items) for kind, items in out.items()}


@dataclass(frozen=True, slots=True)
class AnchorControls:
    """The path controls other than name constraints that a trust anchor certificate carries.

    RFC 5937 sec. 3.2 turns each into an input of the RFC 5280 walk: `policies` narrows
    user-initial-policy-set (None when the anchor lists none, or lists anyPolicy, which narrows
    nothing), the three flags set initial-any-policy-inhibit, initial-explicit-policy and
    initial-policy-mapping-inhibit (the skip value of an extension is not consulted: its presence is
    the signal), and `path_length` is the pathLenConstraint that becomes max_path_length.
    `critical_extensions` lists every extension of the certificate marked critical, so the caller
    can refuse one it does not recognise (RFC 5937 sec. 2).
    """

    policies: frozenset[str] | None
    inhibit_any_policy: bool
    require_explicit_policy: bool
    inhibit_policy_mapping: bool
    path_length: int | None
    critical_extensions: tuple[str, ...]


def anchor_controls(anchor: TrustAnchor) -> AnchorControls | None:
    """The RFC 5937 sec. 3.2 policy, inhibit and path length controls of `anchor`, or None.

    None means the anchor was given without a certificate, so it carries none. A malformed extension
    raises `MalformedExtension`.
    """
    if anchor.certificate is None:
        return None
    certificate = asn1core.parse_certificate(anchor.certificate)
    require_unique_extensions(certificate.extensions, "the trust anchor certificate")
    listed = parse_certificate_policies(certificate.extension(CERTIFICATE_POLICIES))
    policies: frozenset[str] | None = None
    if listed is not None and ANY_POLICY not in {p.policy for p in listed}:
        policies = frozenset(p.policy for p in listed)
    constraints = parse_policy_constraints(certificate.extension(POLICY_CONSTRAINTS))
    basic = parse_basic_constraints(certificate.extension(BASIC_CONSTRAINTS))
    return AnchorControls(
        policies=policies,
        inhibit_any_policy=parse_inhibit_any_policy(certificate.extension(INHIBIT_ANY_POLICY))
        is not None,
        require_explicit_policy=constraints is not None
        and constraints.require_explicit_policy is not None,
        inhibit_policy_mapping=constraints is not None
        and constraints.inhibit_policy_mapping is not None,
        path_length=None if basic is None else basic.path_length,
        critical_extensions=tuple(e.dotted_oid for e in certificate.extensions if e.critical),
    )


def anchor_name_constraints(
    anchor: TrustAnchor, *, enforce_certificate_constraints: bool = True
) -> names.NameConstraints | None:
    """The name constraints a trust anchor puts on every path under it, or None when it has none.

    RFC 5280 sec. 6.1.1 (h) and (i) take the initial permitted and excluded subtrees as inputs, and
    RFC 5937 sec. 3.2 says what a trust anchor's own constraints do to them: "set the
    initial-permitted-subtrees variable equal to the intersection of the permitted subtrees from the
    trust anchor and the user-provided initial-permitted-subtrees", and likewise the union for the
    excluded ones. Two sources feed that here:

    * the restriction passed to `load_anchor(name_restriction=...)`, which is the caller's own
      input and always applies;
    * the nameConstraints extension of the anchor certificate, when
      `enforce_certificate_constraints` is true (RFC 5937's enforceTrustAnchorConstraints, which an
      implementation that does not support the flag "MUST" run as TRUE). Criticality is not
      consulted: RFC 5937 asks for constraints "associated with the trust anchor", and pkix can
      process the extension, which is all criticality asks of a relying party.

    A malformed extension raises `MalformedExtension`.
    """
    constraints: names.NameConstraints | None = None
    if anchor.permitted_subtrees:
        constraints = names.NameConstraints(permitted=_subtree_roots(anchor.permitted_subtrees))
    if enforce_certificate_constraints and anchor.certificate is not None:
        certificate = asn1core.parse_certificate(anchor.certificate)
        require_unique_extensions(certificate.extensions, "the trust anchor certificate")
        extension = names.parse_name_constraints(certificate.extension(names.NAME_CONSTRAINTS))
        if extension is not None:
            constraints = extension if constraints is None else constraints.restrict(extension)
    return constraints
