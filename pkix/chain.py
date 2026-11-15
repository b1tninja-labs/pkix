"""candidate path discovery against a store or a directory of intermediates (RFC 5280 sec. 6.1).

Discovery is the part of path validation that happens before any rule bites: sec. 6.1.1(a) asks the
processing logic for "a prospective certification path of length n", and this module is what supplies
one. Three clauses shape it, and each is quoted where it is used rather than summarised:

* sec. 6.1.3(a)(4) requires "The certificate issuer name is the working_issuer_name", so a path is
  linked by name -- and sec. 7.1 defines that equality through the RFC 4518 preparation and
  `caseIgnoreMatch`, which is why matching goes through `asn1core.names_equal` instead of `==` on
  bytes or on somebody else's name object.
* sec. 4.2.1.9 forbids using a public key "to verify certificate signatures" when the `cA` boolean
  is not asserted, so a pool certificate that is not a CA cannot be a path member.
* sec. 6.1: "A certificate MUST NOT appear more than once in a prospective certification path."

Nothing here validates. Signatures, dates, revocation and constraints belong to sec. 6.1.3 and to
their own rows, so a candidate path may well be one that validation will reject -- which is the point
of a candidate. An empty answer is therefore a real answer, not the silence this module used to warn
about: it says an exhaustive search of a bounded pool found nothing, whereas the stub it replaced
raised because it could not search at all.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from typing import Literal

import asn1core
import asn1core.extensions
import sigwire.verify

from . import _parse
from .errors import (
    MalformedAlgorithm,
    MalformedCertificate,
    PathSearchLimit,
    PkixLimitExceeded,
    SignatureInvalid,
    SignaturePolicyRefused,
    SignatureUnsupported,
)
from .validity import SignatureResult, check_signature

__all__ = [
    "DEFAULT_LIMITS",
    "Anchor",
    "IssuerEdge",
    "KeyIdEvidence",
    "Limits",
    "Path",
    "SignatureOutcome",
    "candidates",
    "issuer_edges",
    "iter_candidates",
    "may_issue",
]

# sec. 6.1.1(d) allows a trust anchor to be named rather than served as a certificate: the anchor
# information is the issuer name, the algorithm, the key and optionally the parameters. A caller
# that holds the certificate gets the name from its subject here.
type Anchor = asn1core.Certificate | asn1core.Name

# One path: the target certificate first, then each issuer's certificate down to, but not
# including, the trust anchor -- sec. 6.1.1(a) and sec. 6.1.1(d) keep those two inputs separate.
type Path = list[asn1core.Certificate]

_BASIC_CONSTRAINTS = "2.5.29.19"
_VERSION_V3 = 2
_TAG_BOOLEAN = 1
_TAG_TRUE = b"\xff"

_AUTHORITY_KEY_IDENTIFIER = "2.5.29.35"
_SUBJECT_KEY_IDENTIFIER = "2.5.29.14"


@dataclass(frozen=True, slots=True)
class Limits:
    """The bounds of candidate path discovery. None of them is an input the document names.

    sec. 6.2 permits them: "An implementation MAY augment the algorithm presented in Section 6.1 to
    further limit the set of valid certification paths", and a search over a pool the peer chose
    needs bounds to be worth running. n certificates that share one name make n! orderings.

    * `max_depth`: the most certificates in one path, the target included.
    * `max_paths`: the most candidate paths the search will produce. Hitting it raises
      `PathSearchLimit("max_paths", ...)` instead of producing the next one, because a silently
      truncated list would read as an exhaustive search; `validate()` turns that into an
      "unsupported" answer that names the bound.
    * `max_nodes`: the most partial paths the search will build, which bounds its time and memory
      whether or not any path reaches an anchor.
    """

    max_depth: int = 8
    max_paths: int = 100
    max_nodes: int = 10_000

    def __post_init__(self) -> None:
        for name in ("max_depth", "max_paths", "max_nodes"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be at least 1, got {value!r}")


DEFAULT_LIMITS = Limits()


def _certificate(value: object, role: str) -> asn1core.Certificate:
    """Accept DER or an `asn1core` certificate; refuse everything else, loudly.

    The refusal names the seam it is guarding. `pkix` spent a while taking `cryptography` objects,
    whose parser re-encodes what it read and whose name comparison is its own; README records that
    role as scheduled out, so a caller handing one over gets told what to parse it with rather than
    an AttributeError from three frames away.
    """
    if isinstance(value, asn1core.Certificate):
        return value
    if isinstance(value, bytes):
        try:
            return _parse.parse_certificate(value)
        except asn1core.Asn1Error as exc:
            raise MalformedCertificate(f"{role} is not a DER certificate: {exc}") from exc
    raise TypeError(
        f"{role} must be DER bytes or an asn1core.Certificate, not {type(value).__name__}: "
        "parse with asn1core.parse_certificate() so the bytes a signature covers "
        "stay the bytes received"
    )


def _anchor_name(anchor: Anchor) -> asn1core.Name:
    if isinstance(anchor, asn1core.Name):
        return anchor
    if isinstance(anchor, asn1core.Certificate):
        return anchor.subject
    raise TypeError(
        f"an anchor must be an asn1core.Name or an asn1core.Certificate, not {type(anchor).__name__}"
    )


def may_issue(certificate: asn1core.Certificate) -> bool:
    """Whether this certificate's key may certify another certificate at all.

    sec. 4.2.1.9: "If the basic constraints extension is not present in a version 3 certificate, or
    the extension is present but the cA boolean is not asserted, then the certified public key MUST
    NOT be used to verify certificate signatures." An empty `SEQUENCE {}` is the asserted-absent
    case: `cA BOOLEAN DEFAULT FALSE` means omission says no, not that nothing was said, and the leaf
    in `tests/fixtures/chains` is a real certificate that spells it exactly that way.

    A version 1 or version 2 certificate is refused rather than waved through. The clause above is
    written about version 3, so the text does not decide the older case, and `ROADMAP.md` records
    that as an open question; failing closed is the alternative to deciding it by accident.
    """
    if certificate.version != _VERSION_V3:
        return False
    extension = certificate.extension(_BASIC_CONSTRAINTS)
    if extension is None:
        return False
    node, _ = asn1core.decode(extension.value)
    if not node.constructed or not node.children:
        return False
    first = node.children[0]
    return first.tag.number == _TAG_BOOLEAN and first.payload == _TAG_TRUE


def _key_identifier(certificate: asn1core.Certificate, oid: str) -> bytes | None:
    """The keyIdentifier of an authority or subject key identifier, or None when absent or unreadable.

    Only ever an ordering hint (sec. 4.2.1.1 calls the authority key identifier a way to identify
    the key, and certificates in the wild carry wrong ones), so a malformed value is "no hint".
    """
    extension = certificate.extension(oid)
    if extension is None:
        return None
    try:
        if oid == _AUTHORITY_KEY_IDENTIFIER:
            return asn1core.extensions.parse_authority_key_identifier(
                extension.value
            ).key_identifier
        return asn1core.extensions.parse_subject_key_identifier(extension.value)
    except asn1core.Asn1Error:
        return None


def iter_candidates(
    leaf: bytes | asn1core.Certificate,
    intermediates: Iterable[bytes | asn1core.Certificate],
    anchors: Sequence[Anchor],
    *,
    limits: Limits = DEFAULT_LIMITS,
) -> Iterator[Path]:
    """Candidate paths from `leaf` to one of `anchors`, shortest first, produced lazily.

    The same paths `candidates()` lists (RFC 5280 sec. 6.1.1(a): length n, beginning with `leaf`,
    excluding the trust anchor), in the order a validator should try them. Raises `PathSearchLimit`
    when `limits` runs out, after yielding every path produced before that.

    The search is breadth first, so the shortest path is the first one yielded and a validator that
    stops at the first path that validates has paid for the fewest. Before searching, the pool is
    reduced to what matters: a certificate that cannot issue (`may_issue`) is dropped, and a
    memo records for every remaining certificate the fewest further certificates needed to reach an
    anchor name. A branch whose certificate cannot reach an anchor, or cannot within `max_depth`,
    is never entered, and a certificate already on the path is never revisited (sec. 6.1). Among
    candidates that continue a path, one whose subject key identifier equals the authority key
    identifier of the certificate it issues is tried first; the identifier is a hint, never a
    filter, so a wrong one costs an attempt and not a path.
    """
    target = _certificate(leaf, "leaf")
    seen_raw = {target.raw}
    pool: list[asn1core.Certificate] = []
    for item in intermediates:
        certificate = _certificate(item, "pool entry")
        # A pool is a set of certificates, so a listing that repeats one is still one certificate,
        # and the target is not its own issuer's issuer.
        if certificate.raw not in seen_raw:
            seen_raw.add(certificate.raw)
            if may_issue(certificate):
                pool.append(certificate)
    anchor_names = {_anchor_name(anchor) for anchor in anchors}
    if not anchor_names:
        return

    by_subject: dict[asn1core.Name, list[int]] = {}
    by_issuer: dict[asn1core.Name, list[int]] = {}
    for index, certificate in enumerate(pool):
        by_subject.setdefault(certificate.subject, []).append(index)
        by_issuer.setdefault(certificate.issuer, []).append(index)

    # Reverse breadth first search over names, so the memo costs the size of the pool and not the
    # square of it when many certificates share one name. `name_needs[N]` is the fewest pool
    # certificates a path still needs once it has reached a certificate whose subject is N, that
    # certificate included; `needs[i]` is the same for one certificate, counting only those after it.
    # A certificate missing from `needs` cannot reach an anchor at all, however deep the search goes.
    name_needs: dict[asn1core.Name, int] = {}
    frontier: deque[asn1core.Name] = deque()
    for anchor_name in anchor_names:
        for index in by_issuer.get(anchor_name, ()):
            subject = pool[index].subject
            if subject not in name_needs:
                name_needs[subject] = 1
                frontier.append(subject)
    while frontier:
        issuer_name = frontier.popleft()
        for index in by_issuer.get(issuer_name, ()):
            subject = pool[index].subject
            if subject not in name_needs:
                name_needs[subject] = name_needs[issuer_name] + 1
                frontier.append(subject)
    needs: dict[int, int] = {}
    for index, certificate in enumerate(pool):
        if certificate.issuer in anchor_names:
            needs[index] = 0
        elif certificate.issuer in name_needs:
            needs[index] = name_needs[certificate.issuer]

    subject_ids = [_key_identifier(c, _SUBJECT_KEY_IDENTIFIER) for c in pool]

    def issuers_of(child: asn1core.Certificate) -> list[int]:
        options = [i for i in by_subject.get(child.issuer, ()) if i in needs]
        wanted = _key_identifier(child, _AUTHORITY_KEY_IDENTIFIER)
        if wanted is not None:
            options.sort(key=lambda i: subject_ids[i] != wanted)  # stable: pool order otherwise
        return options

    produced = 0
    nodes = 0
    queue: deque[tuple[int, ...]] = deque([()])
    while queue:
        indexes = queue.popleft()
        path = [target, *(pool[i] for i in indexes)]
        working = path[-1]
        if working.issuer in anchor_names:
            if produced >= limits.max_paths:
                raise PathSearchLimit(
                    "max_paths", limits.max_paths, f"more than {limits.max_paths} candidate paths"
                )
            produced += 1
            yield path
        if len(path) >= limits.max_depth:
            continue
        for index in issuers_of(working):
            # sec. 6.1: "A certificate MUST NOT appear more than once in a prospective
            # certification path." The bytes are its identity, so two cross-certificates that share
            # a subject and an issuer stay distinct: they are different certificates.
            if index in indexes or len(path) + 1 + needs[index] > limits.max_depth:
                continue
            nodes += 1
            if nodes > limits.max_nodes:
                raise PathSearchLimit(
                    "max_nodes", limits.max_nodes, f"more than {limits.max_nodes} partial paths"
                )
            queue.append((*indexes, index))


def candidates(
    leaf: bytes | asn1core.Certificate,
    intermediates: Iterable[bytes | asn1core.Certificate],
    anchors: Sequence[Anchor],
    *,
    max_depth: int | None = None,
    limits: Limits = DEFAULT_LIMITS,
) -> list[Path]:
    """Every prospective certification path from `leaf` to one of `anchors` (RFC 5280 sec. 6.1).

    Paths come back per sec. 6.1.1(a): length n, beginning with `leaf`, and excluding the trust
    anchor, which sec. 6.1.1(d) keeps as a separate input to validation. Shortest first; within a
    length, pool order except that a certificate the next one's authority key identifier names comes
    before its siblings. Neither ordering is a claim about validity -- it is the cheapest candidate
    tried first, and sec. 6.2 leaves ordering to the implementation.

    An empty list means the search was exhaustive and found nothing. That is the honest answer to
    "no path exists", and the difference from the stub this replaced is that this function looks.
    The search is bounded by `limits` (see `Limits`; `max_depth` overrides its depth): a pool that
    describes more paths than that raises `PathSearchLimit` and never returns a partial list.
    """
    if max_depth is not None:
        if max_depth < 1:
            raise ValueError(f"max_depth must be at least 1, got {max_depth}")
        limits = replace(limits, max_depth=max_depth)
    return list(iter_candidates(leaf, intermediates, anchors, limits=limits))


# ---------------------------------------------------------------- issuer edges over a bag

# How a signature check between two name-linked certificates came out. Each value is one class of
# `pkix.errors` (or success), kept apart for the reason that module gives: "does not verify", "pkix
# does not do this algorithm" and "the policy declined to look" are three different facts.
type SignatureOutcome = Literal["verified", "invalid", "unsupported", "policy_refused", "malformed"]

# What the key identifiers say about an edge: the subject's authorityKeyIdentifier keyIdentifier
# (sec. 4.2.1.1) against the issuer's subjectKeyIdentifier (sec. 4.2.1.2).
type KeyIdEvidence = Literal["agree", "disagree", "absent", "unreadable"]

_AUTHORITY_KEY_IDENTIFIER = "2.5.29.35"
_SUBJECT_KEY_IDENTIFIER = "2.5.29.14"

# Not numbers the document gives: sec. 6.2 lets an implementation "further limit" what it accepts, and a
# bag supplied by somebody else needs a bound before a quadratic search is worth starting. Real root
# programs and their disclosed intermediates sit well inside both (a few thousand certificates, a few
# issuer candidates per certificate); a caller with more says so in the arguments.
_DEFAULT_MAX_CERTIFICATES = 10_000
_DEFAULT_MAX_SIGNATURE_CHECKS = 50_000


@dataclass(frozen=True, slots=True)
class IssuerEdge:
    """`certificates[issuer]` is named as the issuer of `certificates[subject]`, with the evidence.

    An edge exists because the names link (RFC 5280 sec. 6.1.3(a)(4) read with sec. 7.1); every
    other field is evidence about it, and none of them removed an edge. "An unverifiable edge is not
    drawn" is the caller's filter, and `verified` is that filter.
    """

    #: Position of the issuing certificate in the input.
    issuer: int
    #: Position of the issued certificate in the input. Equal to `issuer` for a certificate that is
    #: its own issuer: a self-signed root links to itself and the edge says so.
    subject: int
    #: sec. 6.1.3(a)(1) run with the issuer's key: see `SignatureOutcome`.
    signature: SignatureOutcome
    #: The `SignatureResult` when the outcome is "verified", otherwise None.
    signature_result: SignatureResult | None
    #: The refusal's message when the outcome is not "verified", otherwise None.
    reason: str | None
    #: sec. 4.2.1.1 against sec. 4.2.1.2. Evidence only: see `issuer_edges`.
    key_identifiers: KeyIdEvidence
    #: `may_issue(certificates[issuer])`: sec. 4.2.1.9's cA, read fail-closed. Evidence only.
    issuer_may_issue: bool
    #: The subject certificate is self-issued in the sense of sec. 6.1: "the same DN appears in the
    #: subject and issuer fields". True for every self-edge, and also for a rollover certificate one
    #: key of a CA issued to another key of the same CA.
    self_issued: bool

    @property
    def verified(self) -> bool:
        """The issuer's key verifies the subject's signature: the edge a caller may draw."""
        return self.signature == "verified"

    @property
    def self_edge(self) -> bool:
        """The certificate is linked to itself, by name, as its own issuer."""
        return self.issuer == self.subject

    @property
    def self_signed(self) -> bool:
        """sec. 3.2: a self-issued certificate "where the digital signature may be verified by the
        public key bound into the certificate"."""
        return self.self_edge and self.verified


def _bag_member(value: object, index: int) -> asn1core.Certificate:
    if isinstance(value, asn1core.Certificate):
        return value
    if isinstance(value, bytes):
        try:
            return _parse.parse_certificate(value)
        except asn1core.Asn1Error as exc:
            raise MalformedCertificate(
                f"certificate {index} is not a DER certificate: {exc}"
            ) from exc
    raise TypeError(
        f"certificate {index} must be DER bytes or an asn1core.Certificate, "
        f"not {type(value).__name__}"
    )


def _subject_key_id(certificate: asn1core.Certificate) -> bytes | None:
    extension = certificate.extension(_SUBJECT_KEY_IDENTIFIER)
    if extension is None:
        return None
    return asn1core.extensions.parse_subject_key_identifier(extension.value)


def _authority_key_id(certificate: asn1core.Certificate) -> bytes | None:
    extension = certificate.extension(_AUTHORITY_KEY_IDENTIFIER)
    if extension is None:
        return None
    return asn1core.extensions.parse_authority_key_identifier(extension.value).key_identifier


def _key_id_evidence(subject: asn1core.Certificate, issuer: asn1core.Certificate) -> KeyIdEvidence:
    """Compare what is there; never recompute.

    RFC 4158 sec. 5.3: "Path-building implementations should use existing key identifiers and not
    attempt to re-compute subject key identifiers."
    """
    try:
        authority = _authority_key_id(subject)
        subject_key = _subject_key_id(issuer)
    except asn1core.Asn1Error:
        return "unreadable"
    if authority is None or subject_key is None:
        return "absent"
    return "agree" if authority == subject_key else "disagree"


def _issuer_may_issue(certificate: asn1core.Certificate) -> bool:
    try:
        return may_issue(certificate)
    except asn1core.Asn1Error:
        # An unreadable basicConstraints shows nothing, and may_issue already reads silence as no.
        return False


def _check(
    subject: asn1core.Certificate, issuer: asn1core.Certificate, policy: sigwire.verify.Policy
) -> tuple[SignatureOutcome, SignatureResult | None, str | None]:
    try:
        result = check_signature(subject, issuer, policy=policy)
    except SignatureInvalid as exc:
        return "invalid", None, str(exc)
    except SignatureUnsupported as exc:  # includes UnsignedCertificate, RFC 9925 sec. 4
        return "unsupported", None, str(exc)
    except SignaturePolicyRefused as exc:
        return "policy_refused", None, str(exc)
    except (MalformedAlgorithm, MalformedCertificate) as exc:
        return "malformed", None, str(exc)
    return "verified", result, None


def issuer_edges(
    certificates: Iterable[bytes | asn1core.Certificate],
    *,
    policy: sigwire.verify.Policy = sigwire.verify.DEFAULT,
    max_certificates: int = _DEFAULT_MAX_CERTIFICATES,
    max_signature_checks: int = _DEFAULT_MAX_SIGNATURE_CHECKS,
) -> tuple[IssuerEdge, ...]:
    """Which certificate in a bag names which as its issuer, with the evidence (RFC 5280 sec. 6.1).

    This is the link step of path discovery taken over a whole bag rather than along one path: no
    trust anchor, no target, no validation. Each `IssuerEdge` joins two positions of the input.

    **Name.** An edge is drawn from `certificates[i]` to `certificates[j]` when j's issuer field
    matches i's subject field: sec. 4.1.2.4 says the issuer field "identifies the entity that has
    signed and issued the certificate", sec. 4.1.2.6 that a CA's subject is "a non-empty
    distinguished name matching the contents of the issuer field ... in all certificates issued by
    the subject CA", and sec. 6.1.3(a)(4) that "The certificate issuer name is the
    working_issuer_name". Matching is sec. 7.1's -- the RFC 4518 preparation and caseIgnoreMatch,
    through `asn1core.names_equal` -- and never a comparison of bytes, so a PrintableString and a
    UTF8String spelling of one name, or two spellings that differ in case or insignificant space,
    link. Candidates are found by hashing subjects with `asn1core.Name`'s hash, which is consistent
    with that match, so the quadratic part is only the pairs whose names already agree. A
    certificate with an empty issuer field gets no edge: sec. 4.1.2.4 says the field "MUST contain a
    non-empty distinguished name (DN)", so an empty one names nobody.

    **Signature.** Every name-linked pair is checked with `pkix.validity.check_signature` under
    `policy` (sec. 6.1.3(a)(1)), and the outcome is recorded, not used to drop the pair:
    "verified", "invalid" (`SignatureInvalid`), "unsupported" (`SignatureUnsupported`, including
    RFC 9925's id-alg-unsigned), "policy_refused" (`SignaturePolicyRefused`) or "malformed"
    (`MalformedAlgorithm`: an algorithm identifier or issuer key that breaks its own document). A
    caller that draws only verifiable edges keeps `edge.verified`.

    **Self.** A certificate may be its own issuer. sec. 6.1 calls a certificate self-issued "if the
    same DN appears in the subject and issuer fields", and sec. 3.2 calls it self-signed when "the
    digital signature may be verified by the public key bound into the certificate". Such a
    certificate gets an edge with `issuer == subject` whatever its signature says; `self_signed` is
    the verified case.

    **Key identifiers.** sec. 4.2.1.1 asks for the keyIdentifier "to facilitate certification path
    construction", and sec. 4.2.1.2 says "Applications are not required to verify that key
    identifiers match when performing certification path validation". RFC 4158 sec. 5.3
    (Informational) is plainer: key identifiers are "sorting criteria or hints" and "cannot be used
    to eliminate certificates". So `key_identifiers` is evidence only -- "agree", "disagree",
    "absent" (either side missing, as sec. 4.2.1.1 permits for a self-signed certificate) or
    "unreadable" (an extension present that does not decode) -- and a disagreeing verified edge is
    still a verified edge.

    **cA.** `issuer_may_issue` is `may_issue(issuer)`, recorded and never a filter: a version 1
    root carries no basicConstraints and still issued what it issued, and `may_issue` reads that
    case fail-closed as False. Whether such an issuer may head a path is validation's question.

    **Input.** DER bytes or `asn1core.Certificate`. Bytes that are not a certificate raise
    `MalformedCertificate` naming the position; any other type raises `TypeError`. A certificate
    that appears more than once (same DER) is one certificate: its edges are reported on its first
    position and later copies get none. Edges come back sorted by (subject, issuer).

    **Bounds.** More than `max_certificates` inputs, or more than `max_signature_checks`
    name-linked pairs, raise `PkixLimitExceeded` before any signature is checked. The document
    gives no number; sec. 6.2 lets an implementation "augment the algorithm presented in Section 6.1
    to further limit" what it accepts, and pkix reads that, as `candidates` does for depth, as room
    for a bound on work. The defaults are pkix's choice, not the RFC's.
    """
    if max_certificates < 1:
        raise ValueError(f"max_certificates must be at least 1, got {max_certificates}")
    if max_signature_checks < 0:
        raise ValueError(f"max_signature_checks must not be negative, got {max_signature_checks}")

    bag: list[asn1core.Certificate] = []
    first_position: dict[bytes, int] = {}
    distinct: list[int] = []
    for index, item in enumerate(certificates):
        if index >= max_certificates:
            raise PkixLimitExceeded(
                f"more than {max_certificates} certificates; pass max_certificates to raise the "
                "limit (RFC 5280 sec. 6.2)"
            )
        certificate = _bag_member(item, index)
        bag.append(certificate)
        if certificate.raw not in first_position:
            first_position[certificate.raw] = index
            distinct.append(index)

    by_subject: dict[asn1core.Name, list[int]] = {}
    for index in distinct:
        by_subject.setdefault(bag[index].subject, []).append(index)

    pairs: list[tuple[int, int]] = []
    for subject_index in distinct:
        issuer_name = bag[subject_index].issuer
        if not issuer_name.rdnsets:
            continue
        for issuer_index in by_subject.get(issuer_name, ()):
            # The hash bucket is a shortcut; the sec. 7.1 match is what decides.
            if asn1core.names_equal(bag[issuer_index].subject, issuer_name):
                pairs.append((subject_index, issuer_index))
    if len(pairs) > max_signature_checks:
        raise PkixLimitExceeded(
            f"{len(pairs)} name-linked pairs to check, over the limit of {max_signature_checks}; "
            "pass max_signature_checks to raise it (RFC 5280 sec. 6.2)"
        )

    edges: list[IssuerEdge] = []
    for subject_index, issuer_index in sorted(pairs):
        subject = bag[subject_index]
        issuer = bag[issuer_index]
        outcome, result, reason = _check(subject, issuer, policy)
        edges.append(
            IssuerEdge(
                issuer=issuer_index,
                subject=subject_index,
                signature=outcome,
                signature_result=result,
                reason=reason,
                key_identifiers=_key_id_evidence(subject, issuer),
                issuer_may_issue=_issuer_may_issue(issuer),
                self_issued=asn1core.names_equal(subject.subject, subject.issuer),
            )
        )
    return tuple(edges)
