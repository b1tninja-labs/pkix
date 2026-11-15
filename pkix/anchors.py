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
from . import _parse, names
from .errors import (
    MalformedCertificate,
    MalformedExtension,
    MalformedTrustAnchor,
    PkixError,
    UnusableTrustAnchor,
)
from .extensions import (
    ANY_POLICY,
    BASIC_CONSTRAINTS,
    CERTIFICATE_POLICIES,
    INHIBIT_ANY_POLICY,
    POLICY_CONSTRAINTS,
    PolicyInformation,
    parse_basic_constraints,
    parse_certificate_policies,
    parse_inhibit_any_policy,
    parse_policy_constraints,
    require_unique_extensions,
)
from .validity import SignatureResult, check_signature_with_spki

__all__ = [
    "AnchorControls",
    "CertPathControls",
    "Subtree",
    "TrustAnchor",
    "anchor_controls",
    "anchor_name_constraints",
    "load_anchor",
    "load_trust_anchor_choice",
    "load_trust_anchor_info",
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


#: RFC 5914 sec. 2.5, CertPolicyFlags: the named bits, in bit order.
POLICY_FLAG_NAMES = ("inhibitPolicyMapping", "requireExplicitPolicy", "inhibitAnyPolicy")


@dataclass(frozen=True, slots=True)
class CertPathControls:
    """The CertPathControls of an RFC 5914 TrustAnchorInfo, decoded (RFC 5914 sec. 2.5).

    The taName is the anchor's `issuer` and the embedded certificate its `certificate`; this holds
    the rest. None means the field was absent, which matters: RFC 5914 sec. 2.5 says a present field
    replaces the corresponding extension of the embedded certificate, and an absent one leaves that
    extension in force. RFC 5937 sec. 2 says these values "MUST be processed ... in all cases", so
    they apply whatever `enforce_trust_anchor_constraints` says.
    """

    #: policySet as dotted OIDs, in the order listed.
    policy_set: tuple[str, ...] | None
    #: policyFlags as the names of the bits that are set (`POLICY_FLAG_NAMES`).
    policy_flags: frozenset[str] | None
    #: nameConstr, with the syntax and meaning of the nameConstraints extension.
    name_constraints: names.NameConstraints | None
    #: pathLenConstraint.
    path_length: int | None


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
    #: RFC 5914 TrustAnchorInfo only (None for a certificate anchor): keyId (sec. 2.3), taTitle (sec.
    #: 2.4), the CertPathControls other than taName and certificate (sec. 2.5), and exts (sec. 2.6).
    key_id: bytes | None = None
    title: str | None = None
    cert_path_controls: CertPathControls | None = None
    extensions: tuple[asn1core.Extension, ...] = ()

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
        certificate = _parse.parse_certificate(raw)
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

    self_issued, self_signed = _self_signed(certificate, spki)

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


def _self_signed(certificate: asn1core.Certificate, spki: bytes) -> tuple[bool, bool]:
    """(self_issued, self_signed) as `TrustAnchor` records them."""
    if not certificate.self_issued:
        return False, False
    try:
        check_signature_with_spki(certificate, spki, policy=sigwire.verify.LEGACY)
    except PkixError:
        return True, False
    return True, True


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
    #: Whether an RFC 5914 CertPathControls contributed: those values apply even when trust anchor
    #: constraints are not enforced (RFC 5937 sec. 2).
    from_cert_path_controls: bool = False


_NO_CONTROLS = AnchorControls(None, False, False, False, None, ())

# RFC 5914 sec. 2.6: these "MUST NOT appear in the exts field and are ignored if they do appear".
_IGNORED_IN_EXTS = frozenset({CERTIFICATE_POLICIES, POLICY_CONSTRAINTS, INHIBIT_ANY_POLICY})


def anchor_controls(
    anchor: TrustAnchor, *, enforce_certificate_constraints: bool = True
) -> AnchorControls | None:
    """The RFC 5937 sec. 3.2 policy, inhibit and path length controls of `anchor`, or None.

    Two sources, as RFC 5914 sec. 2.5 orders them:

    * the extensions of the anchor certificate, and the critical exts of a TrustAnchorInfo, when
      `enforce_certificate_constraints` is true (RFC 5937 sec. 3.1's enforceTrustAnchorConstraints);
    * the CertPathControls of a TrustAnchorInfo, always: RFC 5937 sec. 2 says they "MUST be
      processed ... in all cases". Each field that is present replaces the corresponding extension of
      the embedded certificate (RFC 5914 sec. 2.5: policySet for certificatePolicies, policyFlags for
      policyConstraints and inhibitAnyPolicy, pathLenConstraint for basicConstraints'
      pathLenConstraint); an absent field leaves the extension in force.

    None means neither source contributes: a certificate anchor with enforcement off, or an anchor
    given without a certificate or CertPathControls. A malformed extension raises
    `MalformedExtension`.
    """
    from_certificate = (
        _certificate_controls(anchor.certificate)
        if enforce_certificate_constraints and anchor.certificate is not None
        else None
    )
    ta = anchor.cert_path_controls
    if ta is None:
        return from_certificate
    base = _NO_CONTROLS if from_certificate is None else from_certificate
    policies = base.policies
    if ta.policy_set is not None:
        policies = None if ANY_POLICY in ta.policy_set else frozenset(ta.policy_set)
    flags = ta.policy_flags
    critical = base.critical_extensions
    if enforce_certificate_constraints:
        critical += tuple(
            e.dotted_oid
            for e in anchor.extensions
            if e.critical and e.dotted_oid not in _IGNORED_IN_EXTS | {names.NAME_CONSTRAINTS}
        )
    return AnchorControls(
        policies=policies,
        inhibit_any_policy=base.inhibit_any_policy
        if flags is None
        else "inhibitAnyPolicy" in flags,
        require_explicit_policy=base.require_explicit_policy
        if flags is None
        else "requireExplicitPolicy" in flags,
        inhibit_policy_mapping=base.inhibit_policy_mapping
        if flags is None
        else "inhibitPolicyMapping" in flags,
        path_length=base.path_length if ta.path_length is None else ta.path_length,
        critical_extensions=critical,
        from_cert_path_controls=True,
    )


def _certificate_controls(der: bytes) -> AnchorControls:
    """The controls the extensions of an anchor certificate carry (RFC 5937 sec. 2 and 3.2)."""
    certificate = _parse.parse_certificate(der)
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
      process the extension, which is all criticality asks of a relying party;
    * the nameConstr of a TrustAnchorInfo's CertPathControls, always (RFC 5937 sec. 2: "in all
      cases"). When present it replaces the certificate's extension (RFC 5914 sec. 2.5), so the
      certificate's is then not read.

    A malformed extension raises `MalformedExtension`.
    """
    constraints: names.NameConstraints | None = None
    if anchor.permitted_subtrees:
        constraints = names.NameConstraints(permitted=_subtree_roots(anchor.permitted_subtrees))
    ta = anchor.cert_path_controls
    if ta is not None and ta.name_constraints is not None:
        nc = ta.name_constraints
        constraints = nc if constraints is None else constraints.restrict(nc)
    elif enforce_certificate_constraints and anchor.certificate is not None:
        certificate = _parse.parse_certificate(anchor.certificate)
        require_unique_extensions(certificate.extensions, "the trust anchor certificate")
        extension = names.parse_name_constraints(certificate.extension(names.NAME_CONSTRAINTS))
        if extension is not None:
            constraints = extension if constraints is None else constraints.restrict(extension)
    return constraints


# ---- RFC 5914: TrustAnchorInfo and TrustAnchorChoice as anchor sources ---------------------------

_SEQUENCE = asn1core.Tag(16, True)
_INTEGER = asn1core.Tag(2)
_OCTET_STRING = asn1core.Tag(4)
_UTF8_STRING = asn1core.Tag(12)
_SUBJECT_KEY_IDENTIFIER = "2.5.29.14"


def _context(node: asn1core.Node, number: int, *, constructed: bool) -> bool:
    tag = node.tag
    return (
        tag.tag_class is asn1core.TagClass.context
        and tag.number == number
        and tag.constructed is constructed
    )


def _decode_whole(raw: bytes, what: str) -> asn1core.Node:
    try:
        node, end = asn1core.decode(raw, der=True)
    except asn1core.Asn1Error as exc:
        raise MalformedTrustAnchor(f"{what} is not DER: {exc}") from exc
    if end != len(raw):
        raise MalformedTrustAnchor(f"{what} has trailing octets after its value")
    return node


def _as_sequence(node: asn1core.Node) -> bytes:
    """An IMPLICIT [n] SEQUENCE (RFC 5914's module is IMPLICIT TAGS) re-spelled with its own tag.

    The tags here are all below 31, so the identifier is one octet and only it changes.
    """
    return b"\x30" + node.raw[1:]


def _utf8(node: asn1core.Node, what: str) -> str:
    try:
        return (node.payload or b"").decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MalformedTrustAnchor(f"{what} is not UTF-8") from exc


def _small_integer(node: asn1core.Node, what: str) -> int:
    try:
        return asn1core.check_integer(node.payload or b"")
    except asn1core.Asn1Error as exc:
        raise MalformedTrustAnchor(f"{what} is not a DER INTEGER: {exc}") from exc


def _policy_flags(node: asn1core.Node) -> frozenset[str]:
    """CertPolicyFlags (RFC 5914 sec. 2.5), a named-bit BIT STRING.

    DER removes trailing zero bits (X.690 sec. 11.2.2), so a last bit that is clear is refused, and
    a bit RFC 5914 does not name is refused: the controls "MUST be processed" (RFC 5937 sec. 2), and
    a flag pkix cannot read cannot be.
    """
    try:
        unused, data = asn1core.check_bit_string(node.payload or b"")
    except asn1core.Asn1Error as exc:
        raise MalformedTrustAnchor(f"policyFlags is not a DER BIT STRING: {exc}") from exc
    if data and not (data[-1] >> unused) & 1:
        raise MalformedTrustAnchor(
            "policyFlags has trailing zero bits, which DER removes (X.690 sec. 11.2.2)"
        )
    count = len(data) * 8 - unused
    set_bits = {i for i in range(count) if data[i // 8] & (0x80 >> (i % 8))}
    unknown = sorted(i for i in set_bits if i >= len(POLICY_FLAG_NAMES))
    if unknown:
        raise MalformedTrustAnchor(
            f"policyFlags sets bit {unknown[0]}, which RFC 5914 sec. 2.5 does not define"
        )
    return frozenset(POLICY_FLAG_NAMES[i] for i in set_bits)


def _policy_set(node: asn1core.Node) -> tuple[str, ...]:
    extension = asn1core.Extension((2, 5, 29, 32), False, _as_sequence(node), b"")
    try:
        listed: tuple[PolicyInformation, ...] | None = parse_certificate_policies(extension)
    except MalformedExtension as exc:
        raise MalformedTrustAnchor(f"policySet: {exc}") from exc
    if listed is None:  # unreachable: an extension was passed
        raise MalformedTrustAnchor("policySet could not be read")
    if any(p.qualifiers for p in listed):
        raise MalformedTrustAnchor(
            "policySet carries policyQualifiers, which RFC 5914 sec. 2.5 says MUST NOT be included"
        )
    return tuple(p.policy for p in listed)


def _cert_path_controls(
    node: asn1core.Node,
) -> tuple[asn1core.Name, asn1core.Certificate | None, bytes | None, CertPathControls]:
    """CertPathControls (RFC 5914 sec. 2.5): (taName, certificate, its DER, the other controls)."""
    if not node.children:
        raise MalformedTrustAnchor("certPath is not a SEQUENCE beginning with taName")
    first, *rest = node.children
    if first.tag != _SEQUENCE:
        raise MalformedTrustAnchor("taName is not a Name")
    try:
        ta_name = asn1core.parse_name(first)
    except asn1core.Asn1Error as exc:
        raise MalformedTrustAnchor(f"taName is not a Name: {exc}") from exc
    if not ta_name.rdnsets:
        raise MalformedTrustAnchor("taName is an empty sequence, which RFC 5914 sec. 2.5 forbids")
    certificate: asn1core.Certificate | None = None
    certificate_der: bytes | None = None
    policy_set: tuple[str, ...] | None = None
    policy_flags: frozenset[str] | None = None
    name_constraints: names.NameConstraints | None = None
    path_length: int | None = None
    last = -1
    for child in rest:
        number = child.tag.number
        if child.tag.tag_class is not asn1core.TagClass.context or number <= last or number > 4:
            raise MalformedTrustAnchor("certPath has an unexpected or misordered field")
        last = number
        if number == 0 and child.tag.constructed:
            certificate_der = _as_sequence(child)
            try:
                certificate = _parse.parse_certificate(certificate_der)
            except asn1core.Asn1Error as exc:
                raise MalformedTrustAnchor(f"certPath certificate is not DER: {exc}") from exc
        elif number == 1 and child.tag.constructed:
            policy_set = _policy_set(child)
        elif number == 2 and not child.tag.constructed:
            policy_flags = _policy_flags(child)
        elif number == 3 and child.tag.constructed:
            extension = asn1core.Extension((2, 5, 29, 30), False, _as_sequence(child), b"")
            try:
                name_constraints = names.parse_name_constraints(extension)
            except MalformedExtension as exc:
                raise MalformedTrustAnchor(f"nameConstr: {exc}") from exc
        elif number == 4 and not child.tag.constructed:
            path_length = _small_integer(child, "pathLenConstraint")
            if path_length < 0:
                raise MalformedTrustAnchor("pathLenConstraint is negative; it is INTEGER (0..MAX)")
        else:
            raise MalformedTrustAnchor(f"certPath field [{number}] has the wrong form")
    if policy_flags and "requireExplicitPolicy" in policy_flags and policy_set is None:
        raise MalformedTrustAnchor(
            "policyFlags sets requireExplicitPolicy without a policySet; RFC 5914 sec. 2.5 says the "
            "bit MUST be FALSE when policySet is absent"
        )
    controls = CertPathControls(policy_set, policy_flags, name_constraints, path_length)
    return ta_name, certificate, certificate_der, controls


def _check_embedded_certificate(
    certificate: asn1core.Certificate, ta_name: asn1core.Name, spki: bytes, key_id: bytes
) -> None:
    """RFC 5914 sec. 2.5: the certificate's subject "MUST exactly match" taName, its public key
    "MUST exactly match" pubKey, and its subjectKeyIdentifier, if present, "MUST exactly match"
    keyId. "Exactly" is read as the same encoding: the DER of the Name and of the whole
    SubjectPublicKeyInfo."""
    if certificate.subject.raw != ta_name.raw:
        raise MalformedTrustAnchor(
            "the certPath certificate's subject does not exactly match taName (RFC 5914 sec. 2.5)"
        )
    if certificate.subject_public_key_info != spki:
        raise MalformedTrustAnchor(
            "the certPath certificate's public key does not exactly match pubKey (RFC 5914 sec. 2.5)"
        )
    ski = certificate.extension(_SUBJECT_KEY_IDENTIFIER)
    if ski is not None:
        try:
            node, end = asn1core.decode(ski.value, der=True)
        except asn1core.Asn1Error as exc:
            raise MalformedTrustAnchor(f"subjectKeyIdentifier is not DER: {exc}") from exc
        if end != len(ski.value) or node.tag != _OCTET_STRING:
            raise MalformedTrustAnchor("subjectKeyIdentifier is not an OCTET STRING")
        if node.payload != key_id:
            raise MalformedTrustAnchor(
                "the certPath certificate's subjectKeyIdentifier does not exactly match keyId "
                "(RFC 5914 sec. 2.5)"
            )


def _trust_anchor_info(node: asn1core.Node) -> TrustAnchor:
    if node.tag != _SEQUENCE:
        raise MalformedTrustAnchor("TrustAnchorInfo is not a SEQUENCE")
    fields = list(node.children)
    if fields and fields[0].tag == _INTEGER:
        version = _small_integer(fields.pop(0), "version")
        if version == 1:
            raise MalformedTrustAnchor(
                "version v1 is the DEFAULT, which DER does not encode (X.690 sec. 11.5)"
            )
        raise MalformedTrustAnchor(
            f"TrustAnchorInfo version {version} is not v1, the only version RFC 5914 sec. 2.1 defines"
        )
    if len(fields) < 2 or fields[0].tag != _SEQUENCE or fields[1].tag != _OCTET_STRING:
        raise MalformedTrustAnchor("TrustAnchorInfo lacks pubKey and keyId")
    spki_node, key_id_node, *rest = fields
    spki = spki_node.raw
    try:
        algorithm, key_octets = alg.split_spki(spki)
    except PkixError as exc:
        raise MalformedTrustAnchor(f"pubKey is not a usable SubjectPublicKeyInfo: {exc}") from exc
    key_id = key_id_node.payload or b""
    title: str | None = None
    cert_path: asn1core.Node | None = None
    extensions: tuple[asn1core.Extension, ...] = ()
    position = 0  # taTitle, certPath, exts, taTitleLangTag: each at most once, in this order
    for child in rest:
        if child.tag == _UTF8_STRING and position < 1:
            title = _utf8(child, "taTitle")
            if not 1 <= len(title) <= 64:
                raise MalformedTrustAnchor("taTitle is outside SIZE (1..64) (RFC 5914 sec. 2.4)")
            position = 1
        elif child.tag == _SEQUENCE and position < 2:
            cert_path = child
            position = 2
        elif _context(child, 1, constructed=True) and position < 3:
            if len(child.children) != 1:
                raise MalformedTrustAnchor("exts [1] EXPLICIT holds one Extensions value")
            try:
                extensions = asn1core.parse_extensions(child.children[0])
                require_unique_extensions(extensions, "the TrustAnchorInfo exts")
            except (asn1core.Asn1Error, MalformedExtension) as exc:
                raise MalformedTrustAnchor(f"exts: {exc}") from exc
            position = 3
        elif _context(child, 2, constructed=False) and position < 4:
            _utf8(child, "taTitleLangTag")
            position = 4
        else:
            raise MalformedTrustAnchor("TrustAnchorInfo has an unexpected or misordered field")
    if cert_path is None:
        raise UnusableTrustAnchor(
            "this TrustAnchorInfo has no certPath, and RFC 5914 sec. 2.5 says that without it the "
            "trust anchor cannot be used to validate the signature on an X.509 certificate"
        )
    ta_name, certificate, certificate_der, controls = _cert_path_controls(cert_path)
    self_issued = self_signed = False
    if certificate is not None:
        _check_embedded_certificate(certificate, ta_name, spki, key_id)
        self_issued, self_signed = _self_signed(certificate, spki)
    parameters = algorithm.parameters
    return TrustAnchor(
        issuer=ta_name,
        algorithm=algorithm.oid,
        public_key=key_octets,
        parameters=None if parameters is None or alg.is_null(parameters) else parameters.raw,
        spki=spki,
        certificate=certificate_der,
        tbs=None if certificate is None else certificate.tbs_certificate,
        self_issued=self_issued,
        self_signed=self_signed,
        key_id=key_id,
        title=title,
        cert_path_controls=controls,
        extensions=extensions,
    )


def load_trust_anchor_info(der: bytes) -> TrustAnchor:
    """Build the trust anchor information of RFC 5280 sec. 6.1 from an RFC 5914 TrustAnchorInfo.

    pubKey supplies the algorithm, key and parameters of sec. 6.1.1(d), and the taName of certPath
    its trusted issuer name. The rest of certPath (RFC 5914 sec. 2.5) is kept as
    `TrustAnchor.cert_path_controls`, which `anchor_controls` and `anchor_name_constraints` feed to
    `path_walk` whether or not trust anchor constraints are enforced, because RFC 5937 sec. 2 says
    the CertPathControls "MUST be processed ... in all cases".

    Raises `MalformedTrustAnchor` for anything RFC 5914 does not allow (not DER, a version present,
    an empty taName, an embedded certificate that disagrees with taName, pubKey or keyId), and
    `UnusableTrustAnchor` when certPath is absent.
    """
    return _trust_anchor_info(_decode_whole(bytes(der), "TrustAnchorInfo"))


def load_trust_anchor_choice(der: bytes) -> TrustAnchor:
    """A TrustAnchorChoice (RFC 5914 sec. 3) as the trust anchor information of RFC 5280 sec. 6.1.

    The certificate alternative goes to `load_anchor`, and taInfo ([2] EXPLICIT) to
    `load_trust_anchor_info`. The tbsCert alternative ([1] EXPLICIT TBSCertificate) raises
    `NotImplementedError`: pkix does not read it yet, and refuses rather than guess.
    """
    raw = bytes(der)
    node = _decode_whole(raw, "TrustAnchorChoice")
    if node.tag == _SEQUENCE:
        return load_anchor(raw)
    if _context(node, 2, constructed=True):
        if len(node.children) != 1:
            raise MalformedTrustAnchor("taInfo [2] EXPLICIT holds one TrustAnchorInfo")
        return _trust_anchor_info(node.children[0])
    if _context(node, 1, constructed=True):
        raise NotImplementedError(
            "the tbsCert alternative of TrustAnchorChoice (RFC 5914 sec. 3) is not supported"
        )
    raise MalformedTrustAnchor("not a TrustAnchorChoice: RFC 5914 sec. 3 has three alternatives")
