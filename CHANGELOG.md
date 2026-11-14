# Changelog

The format follows Keep a Changelog, and this project adheres to Semantic Versioning.

## Unreleased

### Added

- `pkix.chain.issuer_edges()`: every name-linked (issuer, subject) pair over a bag of certificates (RFC 5280
  sec. 7.1), with the signature outcome kept in five classes, key-identifier agreement, cA, and self-issued
  and self-signed flags as evidence. `PkixLimitExceeded` (new) bounds the bag. Built for `trustatlas`.
- Ed448 certificates and CRLs verify through `sigwire[verify]` (RFC 8410, RFC 8032 sec. 5.2); id-Ed448 with
  parameters is `MalformedAlgorithm`. Compressed EC points stay `SignatureUnsupported` until sigwire
  decompresses them.
- SRV-ID and URI-ID service identity (RFC 9525 sec. 6.2, 6.5; RFC 4985): `identity.srv_reference_identifier()`,
  `identity.uri_reference_identifier()`, `identity.verify_reference_identifiers()`; `verify_service_identity()`
  accepts a `ReferenceIdentifier`.
- `pkix.cab.member()` and `pkix.cab.members()`: Microsoft Cabinet (MS-CAB) member extraction with MSZIP
  inflation, CFDATA checksums verified, and `MalformedCabinet` / `UnsupportedCabinet` (new in
  `pkix.errors`) as the only refusals. Implemented against Microsoft's "Microsoft Cabinet Format" and
  [MS-MCI], retrieved 2026-11-14; reads `authroot.stl` out of `authrootstl.cab` byte for byte as Windows
  `expand.exe` does. `tools/fetch_ctl.py` caches the two pinned Microsoft CTL cabinets outside the tree.

### Security

From the round-11 review of the validators (review B). Two of these change what a caller sees.

- **Secure-by-default change: an unchecked path is no longer `valid`.** `path_walk` and `validate` with no
  `PathInputs.revocation` checker now report `revocation_checked == False` in every result (it used to read
  True for a path that failed before step (a)(3)), and `PathResult.valid` is False for a path the walk
  accepts. `status` is still the answer of RFC 5280 sections 6.1.3 to 6.1.5 ("valid"), so a caller that read
  `status` keeps seeing it; read `valid` to decide. A caller that has decided not to check revocation passes
  `PathInputs(allow_unchecked_revocation=True)`; `revocation_checked` stays False so the decision is visible.
  Callers (and tests) that relied on the old `valid` must pass the flag or a `CrlChecker`.
- **Secure-by-default change: trust anchor constraints are enforced.** A nameConstraints extension on the
  anchor certificate and the restriction given to `load_anchor(name_restriction=)` become the initial
  permitted and excluded subtrees of the walk (RFC 5280 section 6.1.1 (h) and (i), RFC 5937 section 3.2). The
  certificate's extension can be switched off with `PathInputs(enforce_trust_anchor_constraints=False)`; the
  restriction cannot. `load_anchor` now refuses a restriction it cannot turn into a subtree (`ValueError`).
- `chain.candidates()` and `validate()` were exponential in the intermediate pool (10 certificates sharing one
  name took 14.8 s; 9 produced 260,650 paths). Discovery is breadth first and pruned, bounded by the new
  `chain.Limits` (`max_depth`, `max_paths`, `max_nodes`); a pool that exceeds them raises `PathSearchLimit`
  from `candidates()` and `iter_candidates()` and is an "unsupported" answer naming the bound from
  `validate()` (`PathInputs.search_limits`).
- A critical name constraint whose base is an SmtpUTF8Mailbox otherName was filed under a key nothing looked up
  and constrained nothing; it is now the rfc822Name constraint of RFC 9598 section 6 (a mailbox base is
  "unsupported" under RFC 9549 section 2.2, never a pass).
- A dNSName with a trailing dot and a URI containing a backslash, space or control character are
  `MalformedExtension` under a constraint of their name type, as is a constraint base spelled that way; the
  textual comparison used to let them past an exclusion.

From rounds 12 to 14 (the validators and the RFC 9549, RFC 9598 and RFC 9925 audit). These refuse what was
accepted before.

- **A repeated extension is refused** (RFC 5280 section 4.2: "MUST NOT include more than one instance"). A
  certificate in a path, a trust anchor certificate used for constraints, a certificate offered to
  `identity.verify_service_identity` (answered as a mismatch), a CRL, a CRL entry and an extensionRequest of a
  PKCS #10 request (`extensions.check_request_extensions`) that repeat an extension are `MalformedExtension`
  or an invalid path; the readers used to disagree (first instance or last). Sections 5.2 and 5.3 carry no such
  sentence for CRLs and their entries, so there it is pkix's fail-closed choice, not a quotation. New helpers
  `extensions.duplicate_extension` and `require_unique_extensions`.
- **RFC 5937 trust anchor controls are on by default** (`anchors.anchor_controls()`, applied by `path_walk` as
  step "6.1.1 trust anchor controls (RFC 5937 sec. 3.2)" under `PathInputs.enforce_trust_anchor_constraints`,
  which is already True; set it False to switch them off): the anchor's certificatePolicies narrow
  `user_initial_policy_set`, an inhibitAnyPolicy or policyConstraints extension sets the initial inhibit and
  explicit-policy flags, a basicConstraints pathLenConstraint becomes the maximum path length, **a trust anchor
  with no subject name now fails the path**, and **an unrecognised critical extension on the anchor
  certificate fails it**. Anchors that loaded and validated before can fail now. RFC 5914 TrustAnchorInfo is
  still not read.
- **A malformed mailbox or DNS name under a name constraint is `MalformedExtension`**: a mailbox
  (rfc822Name or SmtpUTF8Mailbox) whose host has a trailing dot, an empty label, a space, a backslash or a
  control character, and a dNSName with a space, control character or backslash. `bob@example.com.` used to
  pass an exclusion of `example.com`.
- **A CRL signed with id-alg-unsigned is an undetermined CRL** (RFC 9925 section 4: receivers MUST reject
  it), reported as "invalid" quoting the RFC where it had been "unsupported" next to algorithms pkix merely
  lacks; an unsigned certificate offered as an indirect-CRL signer fails that signer's path.

### Added

- `chain.Limits`, `chain.iter_candidates()`, `errors.PathSearchLimit`, `anchors.anchor_name_constraints()`,
  `PathInputs.search_limits`, `.enforce_trust_anchor_constraints` and `.allow_unchecked_revocation`, and
  `PathResult.unchecked_revocation_allowed` (rows `chain.iter_candidates()`, `anchors.anchor_name_constraints()`,
  `result.revocation_unchecked`).

- `pkix.identity`: RFC 9525 service-identity matching of a server certificate (DNS-ID and IP-ID against the
  subjectAltName, wildcards, IDNA through `idnawire`, no Common Name fallback), with `InvalidReferenceIdentifier`
  (rows `identity.verify_service_identity`, `identity.srv_uri`, `identity.wildcard_public_suffix`).
- `CrlChecker(explicit_deltas=True)` and `RevocationAnswer.reason_code`, `revocation_date` and `on_delta`
  (rows `revocation.crl_explicit_delta`, `revocation.answer_details`), proposed by revokekit.
- `names.mailbox_domain_form`, `mailbox_comparison_form` and `mailboxes_equivalent`: the RFC 9598 section 5
  setup of an email domain (U-labels to A-labels, lowercase), applied to rfc822Name and SmtpUTF8Mailbox
  names and to rfc822Name constraints (row `names.idn_email`). `idnawire` is a new sibling runtime dependency.
- RFC 9598 SmtpUTF8Mailbox in `names` (row `names.smtp_utf8_mailbox`); RFC 9618 sec. 6.2 and 6.3 limits
  (`resolve(max_depth=, max_nodes=)`, `PathInputs.policy_max_depth` and `policy_max_nodes`).
- `validity.check_validity()`: RFC 5280 section 6.1.3 step (a)(2), inclusive of both ends, with an injected
  clock and a refusal of naive datetimes.
- `validity.check_signature()`: step (a)(1) for RSA PKCS #1 v1.5, RSA-PSS, ECDSA (P-256, P-384, P-521) and
  Ed25519, through `sigwire[verify]`, with named failures in `pkix.errors` and RFC 9925's id-alg-unsigned refused.
- `TrustAnchor.verify()`.
- `pkix.errors`.

### Changed

- `anchors` reads through `asn1core` and no longer imports `cryptography`. `TrustAnchor.issuer` is an
  `asn1core.Name`, `public_key` is the stored key octets, and `spki`, `tbs`, `self_issued` and
  `self_signed` are new fields. `cryptography` moved from the runtime to the dev dependencies and
  `sigwire[verify]` joined the runtime ones.
- The roadmap grew from 12 rows to 36 and tracks RFC 9618, RFC 10007, RFC 9608, RFC 9549, RFC 9598 and
  RFC 9925; RFC 8398 and RFC 8399 are recorded as obsolete.

Trust anchors, candidate discovery, validity and signatures are implemented; name constraints, policy,
revocation and `validate()` are stubs that raise `NotImplementedError`. [ROADMAP.md](ROADMAP.md) lists
what has to happen next.

## 0.0.0 - 2026-11-05

### Added

- Package skeleton, obligation matrix and CI gates for pkix.
- `pkix.apps` namespace reserved for composition that is not protocol behaviour.
