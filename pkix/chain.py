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

import asn1core
import asn1core.extensions

from .errors import PathSearchLimit

__all__ = [
    "DEFAULT_LIMITS",
    "Anchor",
    "Limits",
    "Path",
    "candidates",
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
        return asn1core.parse_certificate(value)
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
