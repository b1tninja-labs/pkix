# Specification completeness -- and the roadmap it implies

This is the project's north star: every protocol obligation pkix could plausibly take on,
with an honest status against the code at `HEAD`. It is blunt about gaps on purpose. A
roadmap that overstates its coverage is not a plan, it is marketing.

**The honesty rule:** a row may read `[ok]` only when a named test would fail if the
behaviour regressed. Reading the code and agreeing with it is not enough. That is how
"decoded but never sent" quietly becomes "implemented".

Legend: `[ok]` implemented and pinned by a named test -- `[part]` partial, with what is
missing stated -- `[ ]` not implemented -- `[no]` deliberate non-goal.

Update the affected row in the same commit that changes the behaviour. A row and its test
drift apart within one release, and the document becomes useless exactly when it is needed.

## 1. Obligations

| Obligation | Spec | Status | Where | Milestone |
|---|---|---|---|---|
| `anchors.load_anchor()` | RFC 5280 sec. 6.1.1(d); RFC 6818 | `[ok]` | `tests/test_obligations.py::test_a_trust_anchor_carries_the_name_and_key_that_sec_611_requires` | M1 |
| `chain.candidates()` | RFC 5280 sec. 6.1.1(a), 6.1.3(a)(4), 7.1, 4.2.1.9 | `[ok]` | `tests/test_chain_candidates.py::test_the_served_chain_is_one_candidate_path` | M1 |
| `chain.issuer_edges()` | RFC 5280 sec. 4.1.2.4, 4.1.2.6, 6.1.3(a)(1) and (a)(4), 7.1, 6.1 (self-issued), 3.2 (self-signed); sec. 4.2.1.1 and 4.2.1.2 as evidence, which RFC 4158 sec. 5.3 says "cannot be used to eliminate certificates". For `trustatlas`'s `ta.derive_issuer_edges` (added 2026-11-14 at the owner's request): every name-linked (issuer, subject) pair over a bag of DER certificates, linked with `asn1core.names_equal`. Each edge carries its signature outcome as one of five classes (verified, invalid, unsupported, policy_refused, malformed) under the caller's `sigwire.verify` policy, plus key-identifier agreement, `may_issue` of the issuer, and self-issued and self-signed flags. None of these removes an edge; the caller filters on `verified`. `PkixLimitExceeded` refuses a bag above `max_certificates` (10,000) or `max_signature_checks` (50,000) before any signature is checked; both bounds are pkix's choice, not the RFC's. Not done: validity period, revocation and constraints, which are path checks rather than link checks; the AKI authorityCertIssuer and serial form. Lease refused 2026-11-14 (`NOT_READY`: not an open row of that project) | `[ok]` | `tests/test_issuer_edges.py::test_a_three_certificate_chain_gives_two_edges_and_the_root_self_edge`; `tests/test_issuer_edges.py::test_isrg_root_x1_issues_the_x2_cross_certificate`; `tests/test_issuer_edges.py::test_a_name_match_with_a_wrong_signature_is_present_but_not_verified`; `tests/test_issuer_edges.py::test_an_unsupported_algorithm_is_reported_as_unsupported_not_invalid`; `tests/test_issuer_edges.py::test_a_key_identifier_mismatch_is_evidence_and_does_not_drop_a_verified_edge`; `tests/test_issuer_edges.py::test_name_matching_is_rfc5280_7_1_not_bytes`; `tests/test_issuer_edges.py::test_the_size_bounds_refuse` | M1 |
| `usage.path_permits_purpose()` | Opt-in verifier policy, **not RFC 5280**: section 6 has no extended key usage step, and sec. 4.2.1.12 para. 1 expects the extension "in general" only in end entity certificates, so an intermediate's EKU limiting the leaves below it is a verifier's choice. For `trustatlas` row `ta.ca_usage` (owner, 2026-11-15). For a path and a purpose OID, under a caller-named model of one verifier (`usage.VerifierModel`, no default), answer whether every certificate's extended key usage permits the purpose and why, per certificate (`PurposeVerdict`, `PurposeFinding`). The RFC rules it applies to the leaf under every model: sec. 4.2.1.12 para. 7 (a present extension limits the certificate to the purposes listed), para. 8 (anyExtendedKeyUsage, accepted by both models though the paragraph lets an application refuse it), para. 9 (keyUsage and extended key usage processed independently, the purpose consistent with both; judged when both are present by the notes of para. 13 to 18, serverAuth's as corrected by verified erratum 6414; a purpose with no note is not judged). A CA certificate's keyUsage is reported, never decided (6.1.4(n) is `path_walk`'s). Models, each cited to the verifier's own record: Go `crypto/x509` (go1.27.4 `Certificate.Verify` documentation, and `checkChainForKeyUsage` in `src/crypto/x509/verify.go`: every certificate to the root, unknown-only EKU restricts to nothing) and OpenSSL (`openssl-verification-options`, 3.4 documentation: CA EKU checked for sslclient, sslserver and S/MIME, trust anchors included; the SGC OIDs it also accepts for sslserver are not named there and are not modelled). NSS and Windows CryptoAPI: unverified, not modelled. A malformed or repeated extension is `MalformedExtension`. Never on by default and never part of `path_walk` | `[ok]` | `usage.path_permits_purpose(path, purpose, model=...)`: `tests/test_usage.py::test_path_permits_purpose_judges_each_intermediate_by_its_extended_key_usage`; `tests/test_usage.py::test_a_present_leaf_extended_key_usage_must_list_the_purpose`; `tests/test_usage.py::test_the_leaf_key_usage_must_be_consistent_with_the_purpose`; `tests/test_usage.py::test_openssl_ignores_a_ca_extended_key_usage_for_code_signing_but_not_for_server_auth`; `tests/test_usage.py::test_openssl_checks_the_trust_anchor`; `tests/test_usage.py::test_go_checks_the_root`; `tests/test_usage.py::test_an_unknown_only_extended_key_usage_restricts_an_intermediate_to_nothing_under_go`; `tests/test_usage.py::test_a_malformed_extended_key_usage_is_refused`; `tests/test_usage.py::test_a_repeated_extended_key_usage_is_refused`; `tests/test_usage.py::test_the_model_is_required` | M6 |
| `anchors.rebase` | RFC 5280 sec. 6.1.1(d), 4.1.1.3 | `[ok]` | `tests/test_anchors_asn1core.py::test_anchor_carries_stored_spki_and_tbs_slices` | M1 |
| `anchors.no_cryptography` | the owner's dependency rule of 2026-11-12 | `[ok]` | `tests/test_anchors_asn1core.py::test_package_source_never_imports_cryptography` | M2 |
| `anchors.verify` | RFC 5280 sec. 6.1.3(a)(1) | `[ok]` | `tests/test_anchors_asn1core.py::test_anchor_verify_checks_signatures_under_the_anchor_key` | M2 |
| `validity.check_validity()` | RFC 5280 sec. 6.1.3(a)(2), 4.1.2.5 | `[ok]` | `tests/test_validity.py::test_validity_period_boundaries_are_inclusive` | M2 |
| `validity.unsigned_certificate` | RFC 9925 sec. 3.1, 4 | `[ok]` | `tests/test_signatures.py::test_an_unsigned_certificate_is_refused_as_a_path_signature` | M2 |
| `revocation.unsigned_crl` | RFC 9925 sec. 4: "X.509 signatures of type id-alg-unsigned are always invalid ... When verifying X.509 signatures, receivers MUST reject id-alg-unsigned." (RFC 9925 has no errata; checked in the local table.) The path members were refused already (`validity.unsigned_certificate`). Round 14: a CRL signed with id-alg-unsigned is never a revocation answer and is now an *undetermined* CRL ("invalid", its reason quoting RFC 9925), where it had been reported as "unsupported" next to algorithms pkix merely lacks; an unsigned certificate offered as an indirect-CRL signer fails that signer's path. pkix has no OCSP response verifier, so there is no OCSP signer to refuse: `revocation.status_of()` carries the rule for the day one exists | `[ok]` | `tests/test_crl_processing.py::test_a_crl_that_is_unsigned_is_never_a_revocation_answer`; `tests/test_crl_processing.py::test_an_unsigned_crl_signer_certificate_is_refused_in_the_signer_path` | M5 |
| `algorithms.oid_table` | RFC 3279 sec. 2.2; RFC 4055 sec. 5; RFC 5758 sec. 3.2; RFC 8017 erratum 5154 | `[ok]` | `tests/test_signatures.py::test_every_signature_oid_maps_to_the_hash_its_document_names` | M2 |
| `validity.check_signature()` | RFC 5280 sec. 6.1.3(a)(1), 4.1.1.2, 4.1.1.3; RFC 3279; RFC 4055 sec. 3.1, 5; RFC 5480 sec. 2; RFC 5758 sec. 3.2; RFC 8410 sec. 3, 6; RFC 9881; arithmetic by `sigwire[verify]`. Every algorithm the rows below name verifies (2026-11-14), each row with its own tests: `algorithms.dsa`, `algorithms.ed448`, `algorithms.ml_dsa`, `algorithms.rsassa_pss_key`, `algorithms.ec_compressed`, and the CRL signature as `revocation.check_crl_signature()` | `[ok]` | `tests/test_signatures.py::test_differential_against_cryptography`; `tests/test_algorithms_ed448_compressed.py::test_rfc_8032_ed448_vectors_verify_through_pkix`; `tests/test_algorithms_pss_mldsa.py::test_the_rfc_9881_ml_dsa_65_and_87_certificates_read_as_their_parameter_sets` | M2 |
| `algorithms.rehome` | design: `asn1core` owns structure (PORTFOLIO.md section 9 item 15). `_algorithms.decode_public_key` reads the SPKI through `asn1core.keys.parse_spki`, which enforces RFC 3279 sec. 2.3.1 and 2.3.2, RFC 5480 sec. 2.1.1 and 2.2 and RFC 8410 sec. 3; pkix keeps only which keys it verifies with. signeddata and revokekit already left `_algorithms` | `[ok]` | `tests/test_signatures.py::test_public_keys_are_read_by_asn1core_parse_spki` | M2 |
| `algorithms.ec_compressed` | RFC 5480 sec. 2.2 (compressed points MAY be supported). Since 2026-11-14 a compressed key on P-256, P-384 or P-521 is decompressed by `sigwire.verify.ecdsa.decompress` (sigwire 78c3c10: SEC 1 sec. 2.3.3 and 2.3.4, SP 800-186 appendix D.2.1; pkix keeps no curve arithmetic). An x that names no point (x >= p, no square root) is `MalformedAlgorithm`, never a verdict; the other parity of a real point is a different key, so its signature is invalid | `[ok]` | `tests/test_algorithms_ed448_compressed.py::test_a_compressed_ec_key_verifies_like_its_uncompressed_spelling`; `tests/test_algorithms_ed448_compressed.py::test_a_compressed_point_off_the_curve_is_malformed_not_a_verdict` | M2 |
| `algorithms.rsassa_pss_key` | RFC 4055 sec. 1.2 (an id-RSASSA-PSS key "MUST only" be used for RSASSA-PSS: a PKCS #1 v1.5 signature under it is `SignatureInvalid`), 3.1 (key parameters absent or RSASSA-PSS-params; anything else, NULL included, is `MalformedAlgorithm`), 3.3 (case 3: hash and MGF1 hash match the key's after defaults, saltLength >= the key's, else `SignatureInvalid`; case 2, parameters absent, needs no validation); RFC 5756 sec. 2; RFC 8017 sec. A.2.3 and erratum 5111 (editorial for a verifier). Key read by `asn1core.keys.parse_spki`, parameters by pkix | `[ok]` | `tests/test_algorithms_pss_mldsa.py::test_an_id_rsassa_pss_key_without_parameters_verifies_pss`; `tests/test_algorithms_pss_mldsa.py::test_an_id_rsassa_pss_key_refuses_a_pkcs1v15_signature`; `tests/test_algorithms_pss_mldsa.py::test_key_parameters_restrict_the_signature_parameters`; `tests/test_algorithms_pss_mldsa.py::test_an_absent_field_matches_its_explicit_default`; `tests/test_algorithms_pss_mldsa.py::test_pss_key_parameters_must_be_rsassa_pss_params`; `tests/test_algorithms_pss_mldsa.py::test_a_certificate_signed_under_an_id_rsassa_pss_key` | M2 |
| `algorithms.ed448` | RFC 8410 sec. 3, 6 (parameters absent in the key and the signature algorithm) and verified erratum 7384; RFC 8032 sec. 5.2, 5.2.7, 7.4: pure Ed448 (empty context) through `sigwire.verify.eddsa.verify_ed448`; RFC 8032 errata 5519, 5930, 5968 hold (S bound inside sigwire, a wrong length is an invalid signature). A key sigwire refuses is `MalformedAlgorithm` or `SignaturePolicyRefused`, not a verdict. The CRL example of an unverifiable algorithm in `test_path_walk.py` moved from Ed448 to ecdsa-with-SHA3-256 | `[ok]` | `tests/test_algorithms_ed448_compressed.py::test_rfc_8032_ed448_vectors_verify_through_pkix`; `tests/test_algorithms_ed448_compressed.py::test_a_minted_ed448_certificate_verifies`; `tests/test_algorithms_ed448_compressed.py::test_ed448_signature_parameters_must_be_absent`; `tests/test_algorithms_ed448_compressed.py::test_a_context_signature_is_not_a_pure_ed448_signature`; `tests/test_algorithms_ed448_compressed.py::test_differential_ed448_against_cryptography` | M2 |
| `algorithms.ml_dsa` | RFC 9881 sec. 2, 3, 4 (parameters absent in the signature algorithm and the key, `MalformedAlgorithm` otherwise; key 1312, 1952 or 2592 octets, verified erratum 8699 for -87; pure ML-DSA, empty context) and Appendix C.3 (its ML-DSA-44, ML-DSA-65 and ML-DSA-87 certificates are the oracles); FIPS 204 sec. 4 Table 2 (signature 2420, 3309 and 4627 octets). All three parameter sets verify through `sigwire.verify.mldsa.verify_mldsa44`, `verify_mldsa65` and `verify_mldsa87` (sigwire a9251b0), which need `cryptography` >= 48.0.0; below that each certificate is `SignatureUnsupported` and the arithmetic tests skip. A signature of one parameter set under a key of another is `SignatureInvalid` | `[ok]` | `_algorithms._ml_dsa_key(oid, parameters, key)` with `validity.check_signed_data(...)`: `tests/test_algorithms_pss_mldsa.py::test_the_rfc_9881_ml_dsa_65_and_87_certificates_read_as_their_parameter_sets`; `tests/test_algorithms_pss_mldsa.py::test_rfc_9881_ml_dsa_65_and_87_certificates_verify`; `tests/test_algorithms_pss_mldsa.py::test_tampered_ml_dsa_65_and_87_certificates_are_invalid`; `tests/test_algorithms_pss_mldsa.py::test_ml_dsa_65_and_87_signatures_of_the_wrong_length_are_invalid`; `tests/test_algorithms_pss_mldsa.py::test_ml_dsa_parameter_sets_do_not_cross`; `tests/test_algorithms_pss_mldsa.py::test_a_policy_without_ml_dsa_65_or_87_refuses_rather_than_fails`; `tests/test_algorithms_pss_mldsa.py::test_rfc_9881_ml_dsa_44_certificate_verifies`; `tests/test_algorithms_pss_mldsa.py::test_a_tampered_ml_dsa_44_certificate_is_invalid`; `tests/test_algorithms_pss_mldsa.py::test_the_rfc_9881_certificate_reads_as_ml_dsa_44`; `tests/test_algorithms_pss_mldsa.py::test_ml_dsa_signature_parameters_must_be_absent`; `tests/test_algorithms_pss_mldsa.py::test_ml_dsa_key_parameters_absent_and_size_fixed`; `tests/test_algorithms_pss_mldsa.py::test_an_ml_dsa_44_signature_of_the_wrong_length_is_invalid` | M2 |
| `algorithms.dsa` | RFC 3279 sec. 2.2.2, 2.3.2; RFC 5758 sec. 3.1; parameter inheritance of RFC 5280 sec. 6.1.2(d)-(f), 6.1.4(e)-(f), 6.1.5(c)-(e). Verified by `sigwire.verify.dsa`: refused by `sigwire.verify.DEFAULT` as a policy refusal and admitted by `LEGACY` (PORTFOLIO.md section 9 item 15). PKITS 4.1.4 and 4.1.5 validate under `LEGACY` | `[ok]` | `tests/test_signatures.py::test_dsa_is_refused_by_the_strict_policy_and_verified_under_legacy`; `tests/test_signatures.py::test_dsa_parameters_are_inherited_along_the_path`; `tests/test_pkits.py::test_dsa_cases_are_refused_under_the_strict_policy` | M2 |
| `extensions.key_usage_asn1core` | PORTFOLIO.md section 9 item 15: keyUsage read by `asn1core.extensions.parse_key_usage` (X.690 11.2.2 trailing zero bits refused) | `[ok]` | `tests/test_path_walk.py::test_key_usage_is_read_by_asn1core_and_a_trailing_zero_bit_is_refused` | M3 |
| `chain.ca_constraints` | RFC 5280 sec. 6.1.4(k)-(n), 4.2.1.9, 4.2.1.3; RFC 5480 sec. 3 (verified erratum 6670: "keyTransport" means keyEncipherment) with RFC 8813 sec. 3; RFC 9295 sec. 3 (the new RFC 8410 sec. 5) | `[ok]` | `tests/test_path_walk.py::test_an_ec_key_asserting_key_encipherment_is_rejected_for_its_key_type`; `tests/test_path_walk.py::test_path_length_constraint_zero_stops_a_further_ca`; `tests/test_path_walk.py::test_a_key_usage_without_key_cert_sign_is_rejected`; `tests/test_path_walk.py::test_an_intermediate_without_basic_constraints_ca_is_rejected`; `tests/test_key_usage_consistency.py::test_ec_encipherment_is_refused_rfc8813_sec3`; `tests/test_key_usage_consistency.py::test_xdh_forbidden_bits_are_refused_rfc9295_sec3`; `tests/test_key_usage_consistency.py::test_eddsa_forbidden_bits_are_refused_rfc9295_sec3`. Done in `result.path_walk`: (k) cA, (l)-(m) pathLen with the self-issued exemption, (n) keyCertSign, and (since 2026-11-14) step `4.2.1.3 key usage for the key type` on every certificate through `extensions.check_key_usage_consistency` (raises `KeyUsageInconsistent`, a `MalformedExtension`): id-ecPublicKey refuses keyEncipherment and dataEncipherment; id-ecDH, id-ecMQV, X25519 and X448 need keyAgreement and refuse the signing and encipherment bits; Ed25519 and Ed448 refuse the agreement and encipherment bits, a CA needs keyCertSign, an end entity needs digitalSignature or nonRepudiation. Reading, not text: encipherOnly with decipherOnly together is refused. Not in this row: RSA (RFC 3279 sec. 2.3.1, RFC 4055) | M2 |
| `chain.critical_extensions` | RFC 5280 sec. 4.2, 6.1.4(o), 6.1.5(f) | `[ok]` | `tests/test_path_walk.py::test_an_unknown_critical_extension_fails_and_a_non_critical_one_does_not` | M2 |
| `extensions.unique` | RFC 5280 sec. 4.2: "A certificate MUST NOT include more than one instance of a particular extension." Round-12 review C2 finding 4: a certificate with two subjectAltName extensions was accepted, `Certificate.extension()` reads the first and a dict over `crl.extensions` the last. `path_walk` refuses it at step "4.2 extension uniqueness" for every certificate of the path, `load_anchor` constraints refuse a trust anchor certificate with one, `identity.verify_service_identity` answers a mismatch, `CrlChecker` does not use a CRL or a CRL entry with one, and `extensions.check_request_extensions` refuses a PKCS #10 request that asks for one twice. Basis: only section 4.2 (certificates) has the sentence; sections 5.2 and 5.3 (CRL and CRL entry extensions) have none, so refusing a repeated CRL extension is pkix's fail-closed choice on the shared `Extensions` type, not a quotation. No erratum of RFC 5280 touches section 4.2 on this point (checked in the local errata table; the rfclib MCP was down) | `[ok]` | `tests/test_duplicate_extensions.py::test_path_walk_refuses_a_certificate_with_a_repeated_extension`; `tests/test_duplicate_extensions.py::test_validate_refuses_the_two_san_certificate`; `tests/test_duplicate_extensions.py::test_a_crl_with_a_repeated_extension_is_not_used`; `tests/test_duplicate_extensions.py::test_a_request_with_a_repeated_requested_extension_is_refused` | M2 |
| `chain.issuer_binding` | RFC 5280 sec. 6.1.3(a)(1), (a)(4), 4.2.1.1, 4.2.1.2. (a)(1) under the working key and (a)(4) by section 7.1 name comparison in `path_walk`; key identifiers as a discovery aid, which sec. 4.2.1.1 "RECOMMENDS" to all certificate users, in `chain.iter_candidates` (a matching key identifier is tried first and never filters) and as evidence in `chain.issuer_edges` (2026-11-14: the missing half was already met by those two rows) | `[ok]` | `chain.iter_candidates(leaf, intermediates, anchors)` (the key identifier tried first): `tests/test_chain_candidates.py::test_a_matching_authority_key_identifier_is_tried_first`; `tests/test_path_walk.py::test_an_issuer_that_is_not_the_working_issuer_name_breaks_the_path`; `tests/test_issuer_edges.py::test_a_key_identifier_mismatch_is_evidence_and_does_not_drop_a_verified_edge` | M2 |
| `validity.version1_ca` | RFC 5280 sec. 6.1.4(k): a v1 or v2 intermediate "MUST" be verified out of band "or reject"; pkix rejects. Round 14: the v1 and v2 certificates are built with `asn1core.build.tbs_certificate(version=)`, which `cryptography` cannot do | `[ok]` | `tests/test_path_walk.py::test_a_version_1_or_2_intermediate_is_rejected` | M2 |
| `names.constraint_holds()` | RFC 5280 sec. 6.1.3(b), (c), 4.2.1.10, 7; RFC 9549 sec. 2.2-2.5 | `[ok]` | `tests/test_names.py::test_excluded_wins_over_permitted`; `tests/test_names.py::test_intersection_keeps_the_narrower_subtree`; `tests/test_names.py::test_a_constraint_on_an_unevaluated_form_is_refused_not_guessed` | M3 |
| `names.idn_email` | RFC 9549 sec. 2.3-2.5 (RFC 8399 is obsolete); RFC 9598 (RFC 8398 is obsolete) | `[ok]` | `tests/test_names.py::test_a_mailbox_constraint_is_refused_because_rfc_9549_removed_it`, `tests/test_names.py::test_mailbox_domain_u_labels_become_a_labels_as_rfc_9598_section_5_sets_up`, `tests/test_names.py::test_mailbox_local_parts_are_compared_octet_for_octet`, `tests/test_names.py::test_an_email_domain_that_is_not_idna2008_is_refused_not_compared`, `tests/test_names.py::test_an_rfc822_name_constraint_compares_through_the_a_label_form`. Done: mailbox constraints refused, host part compared case-insensitively, DNS label-by-label, and the RFC 9598 section 5 setup (`mailbox_domain_form`, `mailbox_comparison_form`, `mailboxes_equivalent`): U-labels to A-labels through `idnawire` (the sibling dependency declared 2026-11-13), NR-LDH and A-labels lowercased, an A-label that is not valid IDNA 2008 refused. The Unicode version of the check is the interpreter's. Not this row: `names.idn_dc` (SmtpUTF8Mailbox is row `names.smtp_utf8_mailbox`) | M3 |
| `names.idn_dc` | RFC 5280 sec. 7.3 para. 2 (through sec. 7.1 para. 7): "Conforming implementations shall perform a case-insensitive exact match when comparing domainComponent attributes". RFC 9549 sec. 2.4 (replacing only sec. 7.3 para. 1) is a rule for representing a name ("To represent a label from an IDN in the distinguished name, the implementation MUST convert all U-labels to A-labels"; the value "is defined as an IA5String"), so a conforming DC is already an A-label; this row said until 2026-11-14 that it required converting before comparing, which it does not. The comparison is `asn1core`'s since its `dk.name-dc-compare` (asn1core 1ab3eb8): `names_equal`, `within` and `Name.__hash__` compare a DC by an ASCII case-insensitive exact match, not RFC 4518 StringPrep, for chaining and constraints alike. Beyond the text, a pkix decision: under directoryName constraints (sec. 4.2.1.10, 6.1.4(g)) a non-conforming non-ASCII DC on either side is compared as its A-label through `idnawire`, and one that is not a single valid U-label is `MalformedExtension`; whether chaining should tolerate a U-label DC the same way is with the owner. DC-derived DNS names are not checked against dNSName constraints: RFC 5280 does not require it (erratum 3693 rejected) | `[ok]` | `names._domain_component_form(value)`: `tests/test_names.py::test_domain_component_form_converts_one_u_label_and_refuses_everything_else`; `tests/test_names.py::test_domain_components_compare_by_a_case_insensitive_exact_match`; `tests/test_names.py::test_domain_component_u_labels_become_a_labels`; `tests/test_names.py::test_a_u_label_domain_component_subject_is_constrained_through_its_a_label`; `tests/test_names.py::test_permitted_domain_component_subtrees_intersect_through_the_a_label`; `tests/test_names.py::test_a_non_ascii_domain_component_that_is_not_one_u_label_is_refused`; `tests/test_names.py::test_ascii_domain_components_compare_as_asn1core_compares_them` | M3 |
| `policy.resolve()` | RFC 5280 sec. 6.1.2-6.1.5 as replaced by RFC 9618 sec. 5.1-5.6 | `[ok]` | `tests/test_policy.py::test_the_graph_agrees_with_the_rfc_5280_tree_on_random_small_paths` | M4 |
| `policy.graph` | RFC 9618 sec. 4.1, 4.2 and 5.2-5.5: the policy graph, linear in the certificates | `[ok]` | `tests/test_policy.py::test_the_exponential_example_of_rfc_9618_sec_3_2_stays_linear` | M4 |
| `policy.limits` | RFC 9618 sec. 6.2, 6.3 (fallback bounds on depth and size; defence in depth once the graph exists): `resolve(max_depth=, max_nodes=)` and `PathInputs.policy_max_depth` / `policy_max_nodes`, off by default because the document names no number; a path that reaches a limit fails the policy step naming it | `[ok]` | `tests/test_policy.py::test_the_depth_and_node_limits_of_rfc_9618_sec_6_reject_a_path_that_reaches_them`; `tests/test_path_walk.py::test_the_policy_limits_of_rfc_9618_sec_6_are_inputs_of_the_walk` | M4 |
| `revocation.status_of()` | RFC 5280 sec. 6.1.3(a)(3), 6.3; RFC 6960 | `[ ]` | `tests/test_obligations.py::status_of` | M5 |
| `revocation.crl_checker` | RFC 5280 sec. 6.3.3 (a) to (l) and its last paragraph, with RFC 10007 sec. 4 for (f); sec. 5.2 and 5.3 critical extensions. Fails closed: no usable CRL is UNDETERMINED; a CRL signature pkix cannot verify is "unsupported" | `[ok]` | `tests/test_path_walk.py::test_a_revoked_leaf_fails_and_an_absent_crl_fails_closed`; `tests/test_path_walk.py::test_a_crl_pkix_cannot_verify_is_unsupported_not_good`; the four rows below | M5 |
| `revocation.idp` | RFC 5280 sec. 5.2.5, 6.3.3(b)(2), (d), (e), (l): issuing distribution point (decoded by `asn1core.extensions.parse_issuing_distribution_point`), distribution point names (sec. 4.2.1.13, nameRelativeToCRLIssuer included), onlyContains*, onlySomeReasons and reasons_mask. PKITS 4.14.1-4.14.23, 4.5.3-4.5.8 | `[ok]` | `tests/test_crl_processing.py::test_an_issuing_distribution_point_scope_is_processed_not_refused`; `tests/test_crl_processing.py::test_idp_distribution_point_names_must_match_the_certificates`; `tests/test_crl_processing.py::test_only_some_reasons_crls_must_together_cover_every_reason` | M5 |
| `revocation.indirect_crl` | RFC 5280 sec. 6.3.3(b)(1) cRLIssuer with indirectCRL, sec. 5.3.3 certificateIssuer (each entry attributed to the issuer named last). PKITS 4.14.24-4.14.35 | `[ok]` | `tests/test_crl_processing.py::test_an_indirect_crl_attributes_each_entry_to_its_certificate_issuer`; `tests/test_crl_processing.py::test_a_crl_issuer_named_in_the_dp_must_assert_indirect_crl` | M5 |
| `revocation.separate_crl_key` | RFC 5280 sec. 6.3.3(f): a path for a CRL signer other than the certificate issuer's key, from the same trust anchor (`RevocationRequest.anchor`), revocation included, signers drawn from `CrlChecker(certificates=...)`. PKITS 4.4.19-4.4.21 and the self-issued key-rollover cases of 4.5, 4.6, 4.9, 4.11, 4.12, 4.13.19 | `[ok]` | `tests/test_crl_processing.py::test_a_separate_crl_signing_key_is_validated_from_the_same_anchor` | M5 |
| `revocation.delta_crl` | RFC 5280 sec. 5.2.4 (a)-(d), 6.3.3(a)(2), (c), (h), (i), (k): the current delta CRL with matching issuer, IDP and AKI whose BaseCRLNumber the complete CRL reaches, verified under the step (f) key and searched first; `use_deltas=False` ignores deltas. PKITS 4.15.1-4.15.8 | `[ok]` | `tests/test_crl_processing.py::test_a_delta_crl_is_merged_with_the_complete_crl_it_updates`; `tests/test_crl_processing.py::test_a_delta_crl_takes_a_certificate_off_hold`; `tests/test_crl_processing.py::test_a_delta_crl_alone_is_never_a_complete_crl` | M5 |
| `revocation.crl_explicit_delta` | RFC 5280 sec. 6.3.3 (c), (h), (i) are conditioned on use-deltas alone; only the *obtaining* in step (a) mentions the freshest CRL extension. `CrlChecker(explicit_deltas=True)` applies a delta the caller holds whether or not the certificate or CRL carries FreshestCRL. Default unchanged. Proposed by revokekit `rk.crl-explicit-delta` | `[ok]` | `tests/test_crl_processing.py::test_explicit_deltas_reads_a_delta_nothing_points_at` | M5 |
| `revocation.answer_details` | RFC 5280 sec. 5.3, 5.3.1, 6.3.3 (i), (j): `RevocationAnswer.reason_code` (0 when the entry has no reason code, step (i)(2)), `revocation_date` and `on_delta` of the entry that decided, found by sec. 5.3.3's certificateIssuer rule; None or False for every other status. Proposed by revokekit `rk.crl-answer-details` | `[ok]` | `tests/test_crl_processing.py::test_a_revoked_answer_carries_reason_code_date_and_origin`; `tests/test_crl_processing.py::test_an_indirect_crl_answer_reads_the_entry_of_its_own_certificate_issuer` | M5 |
| `revocation.no_rev_avail` | RFC 9608 sec. 4: step (a)(3) is skipped for noRevAvail or ocsp-nocheck | `[ok]` | `tests/test_revocation.py::test_no_rev_avail_skips_revocation_checking`; `tests/test_revocation.py::test_no_rev_avail_on_a_ca_is_invalid` | M5 |
| `revocation.crl_issuer_key_usage` | RFC 10007 sec. 4: amended step (f) of RFC 5280 sec. 6.3.3 | `[ok]` | `tests/test_revocation.py::test_a_v3_crl_issuer_without_key_usage_now_fails` | M5 |
| `revocation.crl_signature` | RFC 5280 sec. 5.1.1, 6.3.3; verify through `validity.check_signature_with_spki` | `[ok]` | `tests/test_revocation.py::test_a_tampered_crl_fails_its_signature` | M5 |
| `extensions.decoders` | RFC 5280 sec. 4.2.1.3, 4.2.1.4, 4.2.1.5, 4.2.1.9, 4.2.1.11, 4.2.1.14: basic constraints, key usage, policies, mappings, constraints, inhibitAnyPolicy; `asn1core`'s `dk.named-bits` row would take keyUsage | `[ok]` | `tests/test_revocation.py::test_the_key_usage_bits_are_read_by_name` | M3 |
| `names.check_certificate()` | RFC 5280 sec. 6.1.3(b), (c), 4.2.1.10 (subject DN, subjectAltName, emailAddress fallback, self-issued exemption) | `[ok]` | `tests/test_names.py::test_self_issued_certificates_are_exempt_unless_final` | M3 |
| `revocation.skips_revocation()` | RFC 9608 sec. 3, 4 | `[ok]` | `tests/test_revocation.py::test_no_rev_avail_with_an_ocsp_access_method_is_invalid_but_ca_issuers_is_fine` | M5 |
| `revocation.check_crl_issuer_key_usage()` | RFC 10007 sec. 4 | `[ok]` | `tests/test_revocation.py::test_a_v1_or_v2_crl_issuer_is_exempt` | M5 |
| `revocation.check_crl_signature()` | RFC 5280 sec. 5.1.1, 5.1.1.2, 6.3.3 | `[ok]` | `tests/test_revocation.py::test_a_crl_whose_two_algorithm_fields_differ_is_refused` | M5 |
| `result.path_walk` | RFC 5280 sec. 6.1.2 to 6.1.5 as one pass: signatures, dates, revocation through a caller's checker, issuer names, `NameConstraints.restrict()` state, basic constraints and pathLen (k)-(m), keyUsage (n), critical extensions (o) and 6.1.5(f), then `policy.resolve()` (RFC 9618). Three answers: valid, invalid, unsupported; every step recorded | `[ok]` | `tests/test_path_walk.py::test_a_well_formed_path_validates_and_records_every_step`; `tests/test_pkits.py::test_pkits_counts` | M6 |
| `names.smtp_utf8_mailbox` | RFC 9549 sec. 2.5, RFC 9598 sec. 3 and 6 (otherName SmtpUTF8Mailbox, id-on 9): read as a `GeneralName` of kind `SmtpUTF8Mailbox`, refused when it carries a BOM, has no `@` or local part, or a non-ASCII domain (sec. 3: A-labels only), and compared under the rfc822Name constraints as sec. 6 sets out (local part stripped, domain compared octet for octet after lowercasing). Not checked: that an ASCII local part used rfc822Name (an issuer obligation, sec. 3), and U-label to A-label conversion | `[ok]` | `tests/test_names.py::test_an_smtp_utf8_mailbox_is_read_and_compared_under_the_rfc822_constraints`; `tests/test_names.py::test_a_malformed_smtp_utf8_mailbox_is_refused_and_another_other_name_stays_opaque` | M3 |
| `identity.verify_service_identity()` | RFC 9525 sec. 2, 3, 6.1.1, 6.2, 6.3, 6.4, 6.6, 7.1, 7.4 (obsoletes RFC 6125; QT-20): DNS-ID and IP-ID matching against the subjectAltName of an end-entity certificate, wildcard only as the complete left-most label and for one label, an invalid wildcard identifier ignored, IPv4 and IPv6 octet for octet, U-labels of the reference to A-labels through `idnawire`, no Common Name or other subject fallback. `identity.reference_identifier()` builds the reference (IP-ID first, then DNS-ID; refuses a wildcard, a port, a zone, an underscore, an empty label), `identity.dns_id_matches()` is the per-name rule and `identity.matches_service_identity()` is the boolean `tlswire.PkixAuthenticator` takes. Decisions the document leaves open, in `identity.py` and `docs/rfc-map.md`: a lone `*` is never a wildcard, `min_suffix_labels` is the caller's public-suffix floor, one trailing dot on the reference is removed | `[ok]` | `tests/test_identity.py::test_the_simple_website_of_section_4_2_matches_its_dns_id`; `tests/test_identity.py::test_the_ip_id_examples_of_sections_4_2_and_6_1_2`; `tests/test_identity.py::test_a_wildcard_is_the_whole_left_most_label_and_matches_one_label`; `tests/test_identity.py::test_two_wildcards_make_the_presented_identifier_invalid_and_ignored`; `tests/test_identity.py::test_the_common_name_is_never_used`; `tests/test_identity.py::test_an_ip_reference_matches_only_an_ip_address_entry`; `tests/test_identity.py::test_a_u_label_reference_is_converted_to_the_a_label_before_comparing` | M3 |
| `identity.srv_uri` | RFC 9525 sec. 1.5, 2, 6.1.2, 6.2, 6.3, 6.5, 7.2; RFC 4985 sec. 2, 3, App. A.1 (erratum 2520 verified; it rewords the definition of Name only); RFC 6335 sec. 5.1; RFC 3986 sec. 3.1, 3.2, 3.2.2; RFC 3261 sec. 25.1 and RFC 5922 sec. 7.1 for `sip:`. SRV-ID (otherName id-on-dnsSRV 1.3.6.1.5.5.7.8.7, SRVName IA5String `_Service.Name`) and URI-ID (scheme plus reg-name host) matching. The Service and the scheme are compared case-insensitively, the domain portion by the sec. 6.3 rules, and a service type only with its own domain portion. New: `identity.srv_reference_identifier()`, `identity.uri_reference_identifier()` and `identity.verify_reference_identifiers()` (the sec. 6.2 list); `verify_service_identity()` now also takes a `ReferenceIdentifier`. An invalid SRVName or URI-ID in a certificate is ignored (sec. 7.2) and listed; the same text given as a reference is refused. Decisions recorded in `identity.py`: a `sip`/`sips` host is read without `//` and a user part disqualifies it; an IP host in a URI is not a URI-ID (sec. 7.2 over sec. 6.4); percent-encoded hosts never match; wildcards apply to the domain portion; service names are held to RFC 6335 sec. 5.1 | `[ok]` | `tests/test_identity.py::test_the_srv_id_and_uri_id_examples_of_section_6_1_2`; `tests/test_identity.py::test_the_service_type_is_combined_only_with_its_own_domain_portion`; `tests/test_identity.py::test_the_application_service_type_is_compared_case_insensitively`; `tests/test_identity.py::test_an_srv_id_never_matches_a_dns_id_and_a_dns_id_never_matches_an_srv_id`; `tests/test_identity.py::test_a_uri_id_with_another_scheme_does_not_match`; `tests/test_identity.py::test_a_malformed_srv_name_is_ignored`; `tests/test_identity.py::test_an_srv_name_that_is_not_a_non_empty_ia5_string_is_ignored`; `tests/test_identity.py::test_a_uri_without_a_scheme_and_a_reg_name_host_is_not_a_uri_id` | M3 |
| `identity.wildcard_public_suffix` | RFC 9525 sec. 7.1 leaves a wildcard that identifies a public suffix out of scope; `verify_service_identity(min_suffix_labels=)` is the hook and the default is 1. A default backed by the public suffix list belongs with `registrata`, which owns it (PORTFOLIO section 9 item 15), and would be a new dependency edge | `[ ]` | `tests/test_identity.py::test_the_suffix_floor_is_a_caller_choice_because_the_document_leaves_public_suffixes_out` (the hook only) | M3 |
| `policy.self_issued_any_policy` | RFC 9618 sec. 5.3(d)(2)(b): anyPolicy in a self-issued certificate with `i<n` expands as if its policies were listed, even with inhibit_anyPolicy 0; the target (`i=n`) does not. Mutation-checked: dropping the branch fails the first test | `[ok]` | `tests/test_policy.py::test_a_self_issued_ca_with_any_policy_expands_even_when_any_policy_is_inhibited`; `tests/test_policy.py::test_a_self_issued_final_certificate_with_any_policy_does_not_expand` | M4 |
| `result.validate()` | RFC 5280 sec. 6: `chain.iter_candidates()` then `path_walk()` per candidate, shortest path first, stopping at the first the walk accepts | `[ok]` | `tests/test_path_walk.py::test_validate_discovers_the_path_through_the_pool` | M6 |
| `chain.iter_candidates()` | RFC 5280 sec. 6.2 ("MAY augment the algorithm presented in Section 6.1 to further limit the set of valid certification paths"), sec. 6.1 (a certificate appears once per path). Review B finding 1: the exhaustive search over a hostile pool was exponential (10 certificates sharing one name took 14.8 s, 9 produced 260,650 paths). Now breadth first (shortest path first) over a pool pruned to certificates that can issue and can still reach an anchor within `max_depth` (a per-name memo of the fewest certificates still needed), a certificate already on the path never revisited, a matching authority/subject key identifier tried first as a hint and never a filter; `chain.Limits(max_depth=8, max_paths=100, max_nodes=10_000)` bounds the rest, and hitting one raises `PathSearchLimit` (from `candidates()` and `iter_candidates()`) or, from `validate()`, answers "unsupported" naming the bound (`PathInputs.search_limits`). The defaults are pkix's choice, the document names none | `[ok]` | `tests/test_chain_candidates.py::test_ten_same_name_cas_with_no_reachable_anchor_return_at_once`; `tests/test_chain_candidates.py::test_nine_same_name_cas_do_not_enumerate_every_ordering`; `tests/test_chain_candidates.py::test_the_bounds_are_the_callers_to_set`; `tests/test_chain_candidates.py::test_validate_on_a_hostile_pool_answers_unsupported_with_the_named_bound`; `tests/test_chain_candidates.py::test_the_shortest_path_comes_first_even_when_the_pool_lists_the_long_one_first`; `tests/test_chain_candidates.py::test_a_matching_authority_key_identifier_is_tried_first`; `tests/test_pkits.py::test_pkits_counts` | M6 |
| `anchors.anchor_name_constraints()` | RFC 5280 sec. 6.1.1(h) and (i); RFC 5937 sec. 3.1 and 3.2 (enforceTrustAnchorConstraints; an implementation without the flag "MUST" treat it as TRUE). Review B finding 2: `load_anchor(name_restriction=)` stored a subtree nothing read, and the anchor certificate's nameConstraints was ignored. Now both become initial subtrees of `path_walk` (intersect permitted, union excluded) and the walk records a `6.1.1(h)-(i) trust anchor constraints` step; the restriction always applies, the certificate's extension applies unless `PathInputs.enforce_trust_anchor_constraints=False`, criticality is not consulted, a malformed extension is an invalid path, and a restriction `load_anchor` cannot turn into a subtree (an RFC 4514 string, a network) is a `ValueError` at load. Round 14 did the rest of RFC 5937 sec. 2 and 3.2 (`anchors.anchor_controls()`, applied by `path_walk` as step `6.1.1 trust anchor controls (RFC 5937 sec. 3.2)` under the same `enforce_trust_anchor_constraints`): the anchor's certificatePolicies intersect `user_initial_policy_set` (anyPolicy, or none listed, narrows nothing), an inhibitAnyPolicy extension sets initial-any-policy-inhibit, a policyConstraints requireExplicitPolicy or inhibitPolicyMapping field sets initial-explicit-policy or initial-policy-mapping-inhibit (presence is the signal, the skip value is not read), a basicConstraints pathLenConstraint becomes max_path_length, an anchor with no subject name fails the path, and an unrecognised critical extension on the anchor certificate fails it (the recognised set is `PROCESSED_EXTENSIONS`). RFC 5937 is Informational and has no errata (local table). RFC 5914 TrustAnchorInfo and its CertPathControls are row `anchors.tainfo` (2026-11-14). Not done: the sec. 4 wrapper form | `[ok]` | `tests/test_anchor_constraints.py::test_a_directory_restriction_on_the_anchor_is_enforced`; `tests/test_anchor_constraints.py::test_a_critical_name_constraints_extension_on_the_anchor_certificate_is_applied`; `tests/test_anchor_constraints.py::test_enforcement_can_be_switched_off_by_name_and_is_on_by_default`; `tests/test_anchor_constraints.py::test_a_require_explicit_policy_field_on_the_anchor_sets_initial_explicit_policy`; `tests/test_anchor_constraints.py::test_an_inhibit_policy_mapping_field_on_the_anchor_sets_initial_policy_mapping_inhibit`; `tests/test_anchor_constraints.py::test_an_inhibit_any_policy_extension_on_the_anchor_sets_initial_any_policy_inhibit`; `tests/test_anchor_constraints.py::test_the_certificate_policies_of_the_anchor_narrow_the_user_initial_policy_set`; `tests/test_anchor_constraints.py::test_a_path_length_constraint_on_the_anchor_bounds_the_path`; `tests/test_anchor_constraints.py::test_an_unrecognised_critical_extension_on_the_anchor_rejects_the_path`; `tests/test_anchor_constraints.py::test_an_anchor_without_a_subject_name_fails_the_path_when_constraints_are_enforced` | M3 |
| `anchors.tainfo` | RFC 5914 sec. 2, 2.5 and 3 (TrustAnchorInfo, CertPathControls, TrustAnchorChoice; its one verified erratum, 2667, is on the sec. A.1 CMS content-type definition, not these structures); RFC 5937 sec. 2 (CertPathControls "MUST be processed ... in all cases") and 3.2. `anchors.load_trust_anchor_info()` reads a TrustAnchorInfo: pubKey is the key of RFC 5280 sec. 6.1.1(d), taName the trusted issuer name, and nameConstr, policySet, policyFlags and pathLenConstraint apply through `anchor_controls()` whatever `enforce_trust_anchor_constraints` says. A present field replaces the embedded certificate's corresponding extension (sec. 2.5); an absent one leaves that extension under the enforcement flag; critical exts count only when enforced. `anchors.load_trust_anchor_choice()` reads the certificate and taInfo alternatives; tbsCert raises `NotImplementedError`. Refused at load (`MalformedTrustAnchor`): non-DER, any encoded version (v1 is the DEFAULT, X.690 sec. 11.5), an empty taName, an embedded certificate whose subject, SPKI or subjectKeyIdentifier differs from taName, pubKey or keyId (compared byte for byte, a reading of "exactly match"), policyQualifiers, requireExplicitPolicy without policySet, undefined flag bits. No certPath is `UnusableTrustAnchor`: sec. 2.5 says such an anchor "cannot be used to validate the signature on an X.509 certificate". Not done: the tbsCert alternative, TrustAnchorList and its CMS wrapping | `[ok]` | `anchors.load_trust_anchor_info(der)`: `tests/test_trust_anchor_info.py::test_cert_path_controls_apply_even_when_enforcement_is_off`; `tests/test_trust_anchor_info.py::test_a_minimal_trust_anchor_info_validates_a_path_signed_by_its_key`; `tests/test_trust_anchor_info.py::test_name_constr_sets_the_initial_subtrees`; `tests/test_trust_anchor_info.py::test_path_len_constraint_bounds_the_path`; `tests/test_trust_anchor_info.py::test_policy_set_and_policy_flags_become_the_policy_inputs`; `tests/test_trust_anchor_info.py::test_an_embedded_certificate_that_disagrees_with_pub_key_is_refused`; `tests/test_trust_anchor_info.py::test_cert_path_controls_replace_the_certificate_extensions`; `tests/test_trust_anchor_info.py::test_a_version_is_refused`; `tests/test_trust_anchor_info.py::test_malformed_der_is_refused_with_a_pkix_error`; `tests/test_trust_anchor_info.py::test_trust_anchor_choice_reads_certificate_and_ta_info_and_refuses_tbs_cert_loudly` | M3 |
| `names.smtp_utf8_base` | RFC 9598 sec. 6 applies rfc822Name constraints to SmtpUTF8Mailbox. Review B finding 3: a constraint whose base was written as that otherName was filed under the key "SmtpUTF8Mailbox", which no name is compared by, so it constrained nothing. Now filed under rfc822Name; because the base carries a local part, it is the refused mailbox constraint of RFC 9549 sec. 2.2 and a name of either form is "unsupported" | `[ok]` | `tests/test_names.py::test_a_constraint_whose_base_is_an_smtp_utf8_mailbox_is_filed_under_rfc822_name`; `tests/test_names.py::test_such_a_constraint_is_applied_to_both_forms_and_a_mailbox_base_is_unsupported` | M3 |
| `names.malformed_refused` | RFC 5280 sec. 4.2.1.6 (dNSName is preferred name syntax, no trailing dot) and RFC 3986 sec. 2 (no backslash, space or control character in a URI). Review B finding 5: textual comparison let `www.example.com.` through an exclusion of `example.com` and `http://evil.com\@ok.example.net/` through one of `evil.com`. Both are `MalformedExtension` under a constraint of their name type, as is a constraint base spelled that way | `[ok]` | `tests/test_names.py::test_a_dns_name_with_a_trailing_dot_is_refused_under_a_dns_constraint`; `tests/test_names.py::test_a_uri_with_a_backslash_or_a_space_is_refused_under_a_uri_constraint`; `tests/test_names.py::test_a_dns_constraint_base_with_a_trailing_dot_is_refused_when_parsed` | M3 |
| `names.mailbox_host_malformed` | RFC 5280 sec. 4.2.1.10 compares the host of a mailbox as text, and RFC 5321 sec. 4.1.2 gives a domain no empty label, space or backslash. Round 14 (the RFC 9549 and RFC 9598 audit): `bob@example.com.` passed an exclusion of `example.com`, `bob@www.example.com.` one of `.example.com`, and a host with a space or control character escaped both, the rfc822Name twin of review B finding 5. A mailbox (rfc822Name or SmtpUTF8Mailbox) with such a host is `MalformedExtension` under an email constraint; a dNSName with a space, control character or backslash is refused the same way. Address literals in brackets are left to the comparison. The audit found nothing else to fix: RFC 9549 has one erratum (9230, an editorial code point in the introduction, reported not verified) and RFC 9598 and RFC 9925 have none | `[ok]` | `tests/test_names.py::test_a_mailbox_host_that_is_not_a_clean_domain_is_refused_under_an_email_constraint`; `tests/test_names.py::test_a_dns_name_with_a_space_or_control_character_is_refused_under_a_dns_constraint` | M3 |
| `names.smtp_ascii_local` | RFC 9598 sec. 3: "SmtpUTF8Mailbox subjectAltName MUST NOT be used unless the Local-part of the email address contains non-ASCII characters", and sec. 5: such a name and an rfc822Name "will never match". pkix reads an ASCII-local SmtpUTF8Mailbox and compares its domain under the rfc822Name constraints, which cannot widen what a CA may issue; it does not refuse the certificate, because that makes a stray otherName fail an otherwise good DNS-ID check. Owner decision: refuse (strict) or keep. Also unchecked: the lowercase rule for the domain labels (sec. 3) and the NR-LDH shape of an ASCII label | `[ ]` | `tests/test_names.py::test_an_smtp_utf8_mailbox_with_an_ascii_local_part_is_refused` (to be written, only if the owner decides to refuse) | M3 |
| `tests.asn1core_build` | The test helpers on `asn1core.build` (asn1core 7e8d5d7, ROADMAP `dk.build-gaps`). `tests/builders.py::certificate()` builds with `tbs_certificate` and `certificate`. `tests/support.py::mint()` and `test_chain_candidates.py::mint()` build the TBSCertificate, Name, SPKI (RSA, EC P-256/384/521, Ed25519, DSA), signature AlgorithmIdentifier (PKCS #1 v1.5, `rsassa_pss`, ECDSA, DSA, Ed25519) and extensions with `asn1core.build`; `cryptography` only signs. `support.replace_everywhere()` rebuilds the TBS with `name_from_parsed` and `extension_spec_from`, and `tlv`, `join` and `parts` go through `build.tlv`, `build.sequence` and `signed_document_parts`. A differential test keeps the old `cryptography`-builder path: the TBS is byte-equal for every key type, and the whole DER for PKCS #1 v1.5 and Ed25519. `test_signatures.py`, `test_policy.py` and `test_duplicate_extensions.py` hand-encode malformed shapes on purpose, which the builder refuses. Outside this row's helpers, later test files still mint with `CertificateBuilder` (`test_crl_processing.py`, `test_issuer_edges.py`, `test_key_usage_consistency.py`, `test_algorithms_ed448_compressed.py`) | `[ok]` | `tests/test_asn1core_builders.py::test_mint_does_not_use_cryptographys_certificate_builder`; `tests/test_asn1core_builders.py::test_mint_writes_the_tbs_cryptographys_builder_wrote`; `tests/test_asn1core_builders.py::test_replace_everywhere_edits_only_the_signature_fields`; `tests/test_chain_candidates.py::test_mint_does_not_use_cryptographys_certificate_builder` | M3 |
| `result.revocation_unchecked` | RFC 5280 sec. 6.1.3(a)(3). Review B finding 8 (secure by default): with no `revocation` checker every result says `revocation_checked == False`, `PathResult.valid` is False for a path the walk accepts (its `status` stays "valid"), and `PathInputs.allow_unchecked_revocation=True` is the explicit waiver | `[ok]` | `tests/test_path_walk.py::test_a_path_with_no_revocation_checker_is_not_valid_unless_the_caller_waives_the_check`; `tests/test_path_walk.py::test_every_result_says_revocation_was_not_checked_when_no_checker_was_given` | M6 |
| `result.provenance` | design: strategy constitution item 5 | `[ ]` | (to be written) | M6 |
| `corpus.path_validation` | NIST PKITS 1.0.1 (247 cases of section 4), fetched by `tools/fetch_pkits.py` into a cache outside the tree, pinned by size and sha256; outcomes in `tests/pkits_cases.py` | `[ok]` | `tests/test_pkits.py::test_pkits_counts`: **247 pass, 0 not applicable, 0 fail** (2026-11-13; 178/69/0 before the revocation rows and DSA). The test skips, loudly, without the cached corpus | M6 |
| `deps.sigprim_pin` | design: `sigwire[verify]` (merged from the retired `sigprim`, 2026-11-13) is unpublished. CI checks it out, with `asn1core` and `idnawire`, at an explicit commit (`ref:` in `ci.yml` and `security.yml`, 2026-11-14), and the call surface pkix uses is pinned by name, kind and call shape. The pinned commits are on GitHub (`b1tninja-labs/asn1core` at `f4de81f`, `sigwire` at `7bb4201`, `idnawire` at `25c38a5`, 2026-12-02; the last two public, each with an `action.yml` that `ci.yml` and `security.yml` use), and the hosted `ci` and `security` runs of `8f355f7` passed on 2026-12-03. **Not done:** a built wheel still cannot resolve `sigwire` from an index, because none of the three is published | `[part]` | `tests/test_sigwire_surface.py::test_each_called_symbol_accepts_the_call_pkix_makes`; `tests/test_sigwire_surface.py::test_the_pinned_table_covers_every_sigwire_name_pkix_uses` | M6 |
| `store.remember()` | design | `[ ]` | `tests/test_obligations.py::remember` | - |
| `m7.document` | MS-CAB **retrieved 2026-11-14**: "Microsoft Cabinet Format" (learn.microsoft.com `previous-versions/bb417343(v=msdn.10)`, ms.date 2013-11-19, text (c) 1997, with its MSZIP chapter), "[MS-MCI]" section Structures (updated 2019-02-14) and "FCIAddFile function (fci.h)" for the `typeCompress` codes; see "M7 is blocked on a document" below. MS-CTL **still missing**: Microsoft documents only the in-memory `CTL_INFO`, `CTL_ENTRY` and `CTL_USAGE` structures of `wincrypt.h` (ms.date 2018-12-05), which name the fields but give no ASN.1 module, so no tag, OPTIONAL or DEFAULT, and no content-type OID. Lease refused 2026-11-14 (`NOT_READY`: project not Active); worked at the owner's request to unblock `trustatlas` | `[part]` | `tests/test_cab.py::test_the_sample_cabinet_of_the_document_reads_as_its_two_files` (the document's own sample) | M7 |
| `cab.member()` | "Microsoft Cabinet Format" (CFHEADER, CFFOLDER, CFFILE, CFDATA, Checksum Method, UTF Encoding Method) and [MS-MCI] (MSZIP: `CK`, RFC 1951 blocks, history kept, 32 KB) as recorded in `m7.document`: `cab.member(cab, name)` and `cab.members(cab)` return `Member` records (name, inflated data, compression, folder, raw date, time and attribs) from one self-contained cabinet, every non-zero CFDATA checksum verified and every block's size checked. `MalformedCabinet` for bytes that break the format (wrong signature, truncation, `cbCabinet` disagreeing with the input, a record or block past the end, a bad checksum, an MSZIP block without `CK` or inflating to other than `cbUncomp`, a member above `limit` (16 MiB by default) or past its folder); `UnsupportedCabinet` for a cabinet set, a continued folder or block, LZX, Quantum, a version other than 1.x, a locale-dependent name, and a per-datablock reserve with a checksum (the document gives two readings). Byte for byte what Windows `expand.exe` writes for the pinned `authrootstl.cab` (`authroot.stl`, 204,675 octets) and `disallowedcertstl.cab` (`disallowedcert.stl`, 6,704); the cabinets are cached outside the tree by `tools/fetch_ctl.py` and that test skips loudly without them. Lease refused 2026-11-14 (`NOT_READY`: project not Active), see `m7.document` | `[ok]` | `tests/test_cab.py::test_the_pinned_microsoft_ctl_cabinets_yield_what_expand_exe_wrote`; `tests/test_cab.py::test_a_cabinet_written_by_makecab_reads_back`; `tests/test_cab.py::test_the_sample_cabinet_of_the_document_reads_as_its_two_files`; `tests/test_cab.py::test_the_checksum_method_reproduces_the_csum_of_the_sample`; `tests/test_cab.py::test_every_truncation_is_refused_as_malformed`; `tests/test_cab.py::test_a_wrong_signature_is_refused`; `tests/test_cab.py::test_an_oversized_member_is_refused_before_anything_is_inflated`; `tests/test_cab.py::test_a_block_that_inflates_past_cb_uncomp_is_refused`; `tests/test_cab.py::test_no_mutation_of_a_cabinet_escapes_as_anything_but_a_pkix_error` | M7 |
| `ctl.root_program()` | MS-CTL (vendor format, not an RFC). **Blocked by `m7.document`**, now on its CTL half only: the bytes are reachable (`cab.member(..., "authroot.stl")`), the encoding of what they hold is not documented anywhere found | `[ ]` | `tests/test_obligations.py::ctl_root_program` | M7 |
| `ctl.signed_by_microsoft()` | MS-CTL Authenticode. **Blocked by `m7.document` and by `signeddata` (CMS/PKCS #7 verification).** The second block is a dependency direction, not an absence: `signeddata` exists and its `verify()` already asks `pkix.result.validate` for the signer's path (its row `verify.cert_chain`), so pkix importing `signeddata` would be a cycle. Owner decision: the CMS check moves to `signeddata` (or a composer above both), or this row leaves pkix | `[ ]` | `tests/test_obligations.py::ctl_signed_by_microsoft` | M7 |

### What the new rows record

Added 2026-11-13 from the group A roadmap review, each claim re-read through `rfclib` first.

- `validity.check_signature()` was `[part]` here on 2026-11-13: RSASSA-PKCS1-v1_5 (the SHA-2 identifiers and
  SHA-1), RSASSA-PSS with an `rsaEncryption` key, ECDSA over P-256, P-384 and P-521, and Ed25519 verified,
  through `sigwire[verify]`, with the real Let's Encrypt chain plus synthetic certificates from `cryptography`
  as the corpus. The rest, each its own row above, landed by 2026-11-14 (DSA, Ed448, ML-DSA-44/65/87,
  `id-RSASSA-PSS` keys, compressed EC points, the signature on a CRL), so the row is `[ok]`. SHA-1 and RSA
  under 2048 bits are refused by the default `sigwire[verify]` policy, as a `SignaturePolicyRefused` that is
  never reported as a bad signature.
- `anchors.rebase`, `anchors.no_cryptography` and `anchors.verify` close the open question of section 5:
  `anchors` reads through `asn1core`, verifies through `validity`, and `cryptography` left the runtime
  dependencies (it stays a dev dependency, as the oracle and as the thing that mints test certificates).
  The review proposed a `verify()` that "raises until M2" and no such method existed; M2's signature check
  landed in the same change, so `TrustAnchor.verify()` works, and it raises `SignatureUnsupported` for any
  key it cannot check.
- `policy.graph`: the section 6.1.2 and 6.1.3 text of RFC 5280 describes a policy **tree** that RFC 9618
  replaces with a policy **graph**; implementing the 5280 text reintroduces the exponential growth. RFC 9618
  section 6.3 ("limit policy tree size") is an alternative mitigation for implementations that keep the
  tree, so `policy.limits` is defence in depth and not a substitute. The review cited sections 5.2 and 5.3;
  the update runs from 5.1 to 5.6.
- `revocation.crl_issuer_key_usage`: RFC 10007 section 4 requires, for a **v3** CRL issuer certificate, that
  keyUsage be present and carry cRLSign. A v1 or v2 issuer is exempt because those versions have no
  extensions. The review said "a keyUsage/cRLSign check"; the presence requirement is the new part.
- `names.idn_email`: RFC 8398 and RFC 8399 are obsolete (by RFC 9598 and RFC 9549) and are no longer listed
  as sources.
- `chain.ca_constraints`, `chain.critical_extensions`, `chain.issuer_binding`: the checks of section 6.1.4
  steps (k) to (n) and section 4.2, which the candidate search deliberately does not make. `asn1core`
  already lists `unrecognised_critical`; deciding what to do with it is this project's.
- `algorithms.rehome`: `pkix/_algorithms.py` reads AlgorithmIdentifier and SubjectPublicKeyInfo with
  `asn1core`'s codec because `asn1core` has no key decoder yet. It moves there when its `dk.spki-key` row
  lands, and the private TLV helpers that `chain.py` still carries go with it.
- `deps.sigprim_pin`: (id kept from before the merge into `sigwire[verify]` on 2026-11-13) `sigwire` is an
  unpublished sibling checkout. `ci.yml` and `security.yml` check it out, with `asn1core` and `idnawire`, at
  an explicit `ref:` that moves only deliberately, and a built wheel still cannot resolve it from an index.
  The call surface is pinned by `tests/test_sigwire_surface.py`, which also scans `pkix/` for unpinned uses:
  `rsa.verify_pkcs1v15`, `rsa.verify_pss`, `ecdsa.verify`, `dsa.verify`, `eddsa.verify_ed25519`,
  `eddsa.verify_ed448`, `hashes.lookup`; `Policy` (`.rules[...].deprecated_hashes`), `DEFAULT`, `LEGACY`;
  `PolicyRefusal`, `Unsupported`, `MalformedInput`; the rule names `RSA_PKCS1V15`, `RSA_PSS`, `ECDSA`,
  `ED25519`, `ED448`, `DSA`. `sigwire[verify]` itself reaches `cryptography` for the group arithmetic,
  which is the owner's rule for primitives; pkix does not.
- `corpus.path_validation`: the validator's honest corpus is an independent one. No suite (NIST PKITS,
  Wycheproof, BetterTLS or similar) has been fetched or verified here; choosing one, with its source,
  digest and licence, comes before M6.
- `m7.document` is the row the three M7 rows are blocked by: a copy of MS-CAB and MS-CTL, with title and
  revision, retrieved by a person who can reach one. It encodes in the matrix what the prose below says,
  because `projecthub`'s loop reads rows and not paragraphs. `ctl.signed_by_microsoft()` is also blocked by
  `signeddata`, because an Authenticode signature is CMS and none of RFC 5280 covers it.

### Round 2 (2026-11-13): M3 to M5 pieces, and the corpus decision

Read through `rfclib` first: RFC 5280 sec. 4.2.1.10, 6.1.2 to 6.1.5; RFC 9618 sec. 3 to 5 in full; RFC 9549
sec. 2; RFC 9608 sec. 2 to 4; RFC 10007 sec. 4. Errata: RFC 9618 none, RFC 10007 none, RFC 9608 one held
(eid 8012, an abstract typo), RFC 9549 one reported (eid 9230, a code point in the introduction), RFC 5280
errata 3579 on 4.2.1.4 is editorial (a type name). None changes a rule implemented here.

- `policy.resolve()` is RFC 9618's graph. The differential test compares it with a verbatim RFC 5280 policy
  tree on 250 random paths of up to four certificates (policies, mappings, requireExplicitPolicy,
  inhibitPolicyMapping, inhibitAnyPolicy, user-initial-policy-set) and fails when the mapping step is broken.
  Self-issued certificates are not in that random set: row `policy.self_issued_any_policy`.
- RFC 9618 section 5.3(d)(2) is worded differently from RFC 5280's: it iterates over policy values in the
  expected sets and creates one child per value with all parents, where RFC 5280 created one child per
  (parent, value). The code follows 9618.
- RFC 9549 section 2.2 removed mailbox constraints, so an rfc822Name constraint containing "@" raises
  `UnsupportedConstraint`. PKITS predates that and has mailbox cases: expect to mark them as expected
  differences, not failures.
- RFC 5280 section 4.2.1.10 says nothing on a dNSName constraint with a leading period; it is read as one or
  more labels, like URI and mailbox constraints. A decision, recorded in `names.py`.
- `revocation.crl_issuer_key_usage` follows RFC 10007: v3 issuer needs keyUsage present with cRLSign. A v1 or
  v2 issuer is exempt.
- RFC 9608 section 3 profile violations (noRevAvail with cA TRUE, CRL DP, freshest CRL, id-ad-ocsp) raise
  `ProfileViolationError`; the section says the relying party "MUST consider the certificate invalid".
- `validity.check_signed_data` was factored out of `check_signature_with_spki` so a CRL goes through the
  same seam; certificate behaviour is unchanged.

**Corpus decision (row `corpus.path_validation`).** NIST PKITS, "Public Key Interoperability Test Suite",
version 1.0.1 of 2011-04-14, from the NIST CSRC project page `https://csrc.nist.gov/projects/pki-testing`:
descriptions `https://csrc.nist.gov/CSRC/media/Projects/PKI-Testing/documents/PKITS.pdf` and data
`https://csrc.nist.gov/CSRC/media/Projects/PKI-Testing/documents/PKITS_data.zip` (1.0 is kept at
`.../PKITS_v1_0_0.pdf` and `.../PKI-Research-and-Testing/documents/PKITS_data_v1_0_0.zip`). The page was
read on 2026-11-13 and carries no PKITS-specific licence or terms; its only pointer is a generic site
"Copyrights" link, and the nist.gov copyright page returned 404 when fetched. Terms are therefore **not
established**, so nothing was downloaded. The coordinator or owner decides whether NIST's generic policy
for government-authored material is enough to fetch it into scratch. Until then the validator's corpus is
synthetic certificates minted by `cryptography` (tests/builders.py) plus the recorded real chains.
PKITS was written against RFC 3280 and predates RFC 9549 (mailbox constraints) and RFC 9618 (the graph).

### Round 3 (2026-11-13): the path walk, and PKITS as the corpus

Read through `rfclib` first: RFC 5280 sec. 6.1.2(k), 6.1.3, 6.1.4, 6.1.5 and 6.3.3, and the errata list
(6 verified, none on section 6.1.3 to 6.1.5 or 6.3.3; eid 5938 on section 6.1 is wording about the
goal of validation).

- `result.path_walk` joins the existing pieces in section order and stops at the first failing step,
  as section 6.1.4 says the procedure "terminates". Its answer is valid, invalid or unsupported, and
  every step is recorded with its certificate number. Revocation is a caller's `RevocationChecker`;
  without one, `revocation_checked` is False and the walk says it did not look.
- **Spec correction to section 5 below.** The open question on version 1 CA certificates read section
  4.2.1.9 alone. Section 6.1.4(k) does decide it: for a v1 or v2 intermediate "the application MUST
  either verify that certificate i is a CA certificate through out-of-band means or reject the
  certificate". pkix rejects, which the text permits; it is no longer a guess.
- `revocation.CrlChecker` is section 6.3.3 for complete CRLs from the certificate's issuer and fails
  closed: no usable CRL is UNDETERMINED, which fails the path. One complete CRL that revokes settles
  it; a certificateHold or a "good" with delta CRLs present is "unsupported", because a delta can
  change either.
- PKITS 1.0.1: `PKITS_data.zip`, 3,052,513 octets, sha256
  `592f66030d2eff80fced7ad022e197d96b7ee4ccce7da9df9c9b2007b1665665` (read 2026-11-13, Last-Modified
  2024-09-29, members dated 2011-04-14). The outcomes were read from `PKITS.pdf`, 5,027,216 octets,
  sha256 `506913f4b727704ee1b52b17aa472dc6fbcf01e41e7ad88ba505f29c1a74d9ea`. 247 cases (224 tests,
  some with several inputs): **178 pass, 69 not applicable, 0 fail**, validated at 2020-06-01Z.
  Nothing of the corpus is in the tree. PKITS predates RFC 9549, but no mailbox-constraint case
  came out "unsupported": every 4.13 case passes.
- Two PKITS certificates and one CRL (`BadCRLSignatureCACRL.crl`) declare a nonzero unused-bit count
  in signatureValue, which `asn1core` refuses; the walk reports them unreadable, and the cases
  expecting rejection pass for that reason rather than for a failed signature.

### Round 4 (2026-11-13): the CRL algorithm in full, DSA, and the 69 PKITS cases

Read through `rfclib` first: RFC 5280 sec. 4.2.1.13, 5.2.3, 5.2.4, 5.2.5, 5.3.3, 6.1.4, 6.3.3; RFC 10007
sec. 4; RFC 3279 sec. 2.2.2, 2.3.2 and its errata (5 verified, 2 held, none on those sections); RFC 5758
sec. 3.1. RFC 5280 errata on the CRL sections: none verified; 3674 (held, editorial) renames the
"distribution field" of 6.3.3(b)(2)(i) to distributionPoint, which is how it is read here.

- **PKITS 1.0.1 went from 178 pass, 69 not applicable, 0 fail to 247 pass, 0 not applicable, 0
  fail.** Every formerly not-applicable invalid case was checked to fail for the reason the PKITS
  document gives (revoked, or status undetermined), not by accident. 4.1.6 still fails because
  `asn1core` refuses its signatureValue's unused bits, as recorded in round 3.
- `CrlChecker` is now section 6.3.3 as written: per distribution point, then the assumed DP of the
  last paragraph; reasons_mask to all-reasons; (b)(1) cRLIssuer with indirectCRL; (b)(2) IDP scope;
  (f) a separate CRL signer whose path is validated from the same trust anchor; (c), (h), (i)
  delta CRLs. The old "unsupported" answers for IDPs, indirect CRLs, separate keys and present
  deltas are gone. `CrlChecker` takes `certificates=` (possible CRL signers) and `use_deltas=`.
- `asn1core` now decodes IssuingDistributionPoint, cRLNumber, deltaCRLIndicator, certificateIssuer
  and freshestCRL, and DSA keys; pkix's `_algorithms.decode_public_key` reads through
  `asn1core.keys.parse_spki` (row `algorithms.rehome`).
- Decisions the text leaves open, taken here, each a reading rather than a quotation:
  - **all-reasons excludes ReasonFlags bit 0, "unused".** Section 5.2.5 says a revoked certificate
    on a CRL with onlySomeReasons "MUST be assigned a revocation reason other than unspecified", so
    nothing can be filed under bit 0, and a partition that omits it covers every reason (cryptography
    cannot set the bit at all). PKITS 4.14.15 to 4.14.21 pass either way.
  - **A CRL may vouch for its own signer.** PKITS 4.14.30 expects the certificate of an indirect CRL
    issuer to be covered by the indirect CRL that issuer signs. While a CRL signer's path is being
    validated, its CRL is verified under the candidate's key without re-entering the same path; such
    a CRL is tried after every other CRL. Nesting is bounded at 4 (sec. 6.2 permits limits).
  - A CRL signer's path is validated with the default inputs of sec. 6.1.1 (any-policy, no
    explicit policy) and the checker's signature policy; sec. 6.3.3(f) names only the trust anchor.
  - CRLs are tried newest thisUpdate first, and a CRL without an IDP corresponds to every DP.
  - With use-deltas set and a freshest CRL present, a missing delta does not make the answer
    UNDETERMINED: the complete CRL is still complete for its scope (sec. 6.3.3(a)(2) asks to obtain
    one; it does not make its absence fatal).
- DSA: RFC 5280 sec. 6.1.4(e)-(f) carried as working_public_key_parameters for DSA only (the one
  algorithm pkix verifies whose parameters are inherited); `PathResult.working_public_key_parameters`
  is section 6.1.5(d)'s output. PKITS runs its three DSA cases under `sigwire.verify.LEGACY`.

The Milestone column places each row on the ladder in section 2, using that ladder's own wording. Two placements are a reading and not a quotation: `result.validate()` sits at M6 because the conformance trace exercises the whole-path entry point, and `store.remember()` is a design row the ladder does not place, so it carries `-`.

### Why the CTL rows belong here and not in `trustatlas`

`trustatlas` collects the published trust programs of several vendors and joins them by hash. For
Mozilla and curl that needs no parsing at all — `certdata.txt` is text, `cacert.pem` is PEM — and its
rule is that it interprets nothing. Microsoft publishes its program as a CAB containing one member,
`authroot.stl`, whose records are trust blobs in a vendor binary format; the only published form
reachable from a Linux container is served over **plain HTTP**, so the signature inside the CTL is the
sole integrity protection it has. Decoding it is protocol logic with a silent failure mode — a wrong
record boundary yields a plausible list of thumbprints, which is the exact shape of error that makes a
trust map wrong rather than merely incomplete. A second, laxer parser in the collector directory is
the failure this file's honesty rule exists to prevent, so the obligation lives here.

Pinned bytes the implementation will be tested against, from `trustatlas`'s sweep of 2026-11-07
(`tools/collect_ctl.py`; the container re-fetched and reproduced both hashes):

- `authrootstl.cab` — 80,353 octets, `sha256 c0aa761fb7d8d1e4449a8990…`, `application/vnd.ms-cab-compressed`
- `disallowedcertstl.cab` — 5,652 octets, `sha256 1f2719b100fcc59601f0dbb2…`, the blocklist

`cab.member()` is the first slice and is independently testable: a CAB's CFHEADER, CFFOLDER and CFFILE
records name its member and its uncompressed size, and the folder's compression field says whether the
member must be inflated before anything downstream can read it. `ctl.root_program()` depends on that
answer, and `ctl.signed_by_microsoft()` is what turns "bytes as delivered over HTTP" into a claim about
the program rather than about the network path.

### M7 is blocked on a document, and the block is recorded so it is not guessed around

Milestone M7 was not implemented on 2026-11-07 because the normative text could not be reached, and
every field of a CAB or a CTL would otherwise have come from a model's recollection. That is the exact
failure this project's rules exist to prevent, and it has form in this repository's neighbour: a tile
parser written against an assumed TranscriptItem prefix returned `0x00` where `0x06` was expected, and
a trust count compared against `CKT_NSS_TRUSTED_CONNECT_PEER`, a constant that does not exist. Both
looked like clean results.

What was tried, all on 2026-11-07, so the next attempt starts here rather than re-running the dead ends:

| Source attempted | Result |
|---|---|
| `https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cab/` | **HTTP 404** |
| `https://winprotocoldoc.blob.core.windows.net/productionwindowsarchives/MS-CAB.pdf` | **HTTP 409** |
| the same blob for `MS-CTL.pdf`, `MS-WINCAB.pdf` | **HTTP 409** |
| web search for the CFHEADER/CFFOLDER pages | CAPTCHA, no results |
| Wikipedia's cabinet article | **no byte-level field tables at all**, and flagged as containing original research |

Re-attempted 2026-11-11, four sources the table above did not try. Still unreachable, and the
shape of the failure is now clearer than it was:

| Source attempted | Result |
|---|---|
| `https://interoperability.blob.core.windows.net/files/MS-CAB/[MS-CAB].pdf` (and MS-CTL) | **DNS does not resolve** from this environment; the host is outside the egress allow-list |
| `https://web.archive.org/cdx/search/cdx?url=learn.microsoft.com/...ms-cab*` | **HTTP 503**, so no archived copy could even be located, let alone fetched |
| `https://learn.microsoft.com/en-us/openspecs/file_formats/ms-cab/` and `.../windows_protocols/ms-ctl/` | **HTTP 404** — and this is the correction to the 2026-11-07 entry: `learn.microsoft.com` itself resolves and answers (a legacy `msdn.microsoft.com` URL returned 200 by redirecting), so the host was never the obstacle. The document is. |
| `https://learn.microsoft.com/api/search?search=CFHEADER cabinet file format` | 30 results, **none of them the specification** — no CFHEADER/CFFOLDER page exists on the site any more |

So the block is not a network policy that a different route would satisfy: Microsoft appears to
have withdrawn the MS-CAB pages from the site that carried them, the PDF archive host is
unreachable from here, and the one place that could hold a superseded copy — the Wayback
Machine — would not answer. **M7 remains blocked, and `cab.member()` stays `[ ]`.**

Two things this section should record about the loop rather than about the network. First,
`sdk-forge/loop.py next` recommended `cab.member()` on 2026-11-11 as the portfolio's next
obligation. Its arithmetic is eligibility over board fields — Active projects, row status,
milestone, dependencies — and it does not read this prose, so a block that exists only as a
paragraph and a native link is invisible to it. Second, that is precisely why the exit rule below
is written as a rule about evidence rather than about effort: the recommendation was followed far
enough to look for the document, and the document is what refused.

Two negative observations from poking the pinned CABs directly, recorded as *where it hurt*, not as
format knowledge: the CFHEADER and CFFOLDER records at the offsets tried parsed consistently with the
member name and sizes visible in the raw bytes, and **iteration of CFFILE records failed twice** on the
variable-length name field. That is the field whose exact terminator and padding rule must come from the
document, because a one-byte error there produces a file list that looks entirely plausible. No field
layout, offset, or padding rule is asserted anywhere in this file.

Found on 2026-11-14, by a route the two tables above did not try. Microsoft's site search
(`learn.microsoft.com/api/search?search=tcompTYPE_MSZIP`) leads to the pages that still carry the
format, and the cabinet document lives under **previous-versions**, not openspecs:

| Source | Result |
|---|---|
| `https://learn.microsoft.com/en-us/previous-versions/bb417343(v=msdn.10)` | **HTTP 200**, 282,783 octets: "Microsoft Cabinet Format", ms.date 2013-11-19, text (c) 1997. Byte-level CFHEADER, CFFOLDER, CFFILE and CFDATA tables, the CSUMCompute source, the UTF Encoding Method, a 253-octet sample cabinet with its checksum, and the chapter "Microsoft MSZIP Data Compression Format" |
| `https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-mci/3048c471-f739-4d30-bcb3-a962cfe84a69` | **HTTP 200**: "[MS-MCI]" Structures, updated 2019-02-14. MSZIP in normative language: the signature 0x43 0x4B, RFC 1951 blocks, history maintained, at most 32 KB per block |
| `https://learn.microsoft.com/en-us/windows/win32/api/fci/nf-fci-fciaddfile` | **HTTP 200**: `tcompTYPE_NONE` 0x0000 and `tcompTYPE_MSZIP` 0x0001. The cabinet document defers the codes to "each compression format's specification" and the MSZIP chapter gives none, so reading the API values as the on-disk ones is a reading; the document's sample (0) and both Microsoft cabinets (1) agree with it |
| `https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/ns-wincrypt-ctl_info` (and `ctl_entry`, `ctl_usage`) | **HTTP 200**, ms.date 2018-12-05, but an in-memory C structure, not an encoding. No search on the site for the CTL's ASN.1, `szOID_CTL` or `authroot.stl` found one |

Two things the cabinet document settled. The CFFILE name that failed twice above is NUL-terminated with
no padding; the failure was the probe's. And the document is not free of error: it says cbCFData is
absent when cfhdrRESERVE_PRESENT "is set", against its own structure and the two sibling fields, and it
describes the checksum as covering the CFDATA reserve in one sentence and not in its code. `pkix.cab`
reads the first as a typo and refuses to choose on the second (both are in its docstrings).
`cab.member()` was implemented against these pages and moved to `[ok]`; the two CTL rows stay `[ ]`.

**Exit rule for M7, therefore:** it is implemented against a retrieved copy of the specification, with
the document's title and revision recorded in the commit that lands the code. A row may not move from
`[ ]` on the strength of a parser that agrees with itself; it moves when the pinned
`authrootstl.cab` and `disallowedcertstl.cab` fixtures parse into entries a named test asserts on, and
when `signed_by_microsoft()` has checked the signature — without which the whole exercise describes an
HTTP response rather than the Windows program.



## 2. Milestones

- M1 anchors and chain discovery with a fixture set of real chains
- M2 section 6.1.3 step (a), basic certificate processing: signature, dates, issuer matching, critical
  extensions (this line cited section 6.2 until 2026-11-13; section 6.2 is "Using the Path Validation
  Algorithm", and `validity.py` was corrected to 6.1.3 on 2026-11-07)
- M3 name constraints including excluded subtrees and the issuance-time exception
- M4 policy mapping, constraints and anyPolicy
- M5 revocation interface plus CRL and OCSP backed implementations and cross-checks against openssl verify
- M6 publication: 0.1.0 with the conformance trace against NIST and vendor path test suites
- M7 vendor program containers: CAB member extraction, then the CTL record and Authenticode rows above,
  accepted by the pinned `authrootstl.cab` and `disallowedcertstl.cab` fixtures. `trustatlas` cannot say
  what the Windows program trusts until this lands; today it can only pin the bytes it was given.

Every milestone is accepted by its rows above flipping to `[ok]` with a named test, not by
the code existing. Coverage in `pyproject.toml` ratchets in the same commit.

## 3. Errata watch

Read through `rfclib` on 2026-11-13; [docs/rfc-map.md](docs/rfc-map.md) carries the full table, with each
document's status, its errata and what it changes here.

- RFC 5280 carries 6 verified errata and is updated by RFC 6818, RFC 9549, RFC 9598, RFC 9608, RFC 9618,
  RFC 9925 and RFC 10007. **RFC 8398 and RFC 8399, which this line listed until 2026-11-13, are obsolete**
  (by RFC 9598 and RFC 9549 respectively); implement the successors. The updates are not editorial:
  RFC 9618 replaces the policy tree with a graph (`policy.graph`), RFC 10007 amends the CRL issuer check
  of section 6.3.3 (`revocation.crl_issuer_key_usage`), RFC 9608 amends step (a)(3) of section 6.1.3
  (`revocation.no_rev_avail`), RFC 9549 and RFC 9598 change name constraints and email names
  (`names.idn_email`), and RFC 9925 adds a placeholder signature algorithm that must never verify
  (`validity.unsigned_certificate`, done).
- RFC 5912 carries 8 verified errata.
- RFC 6960 carries 6 verified errata.
- The signature documents, each with errata: RFC 3279 (5), RFC 4055 (2, updated by RFC 5756), RFC 5480 (2,
  updated by RFC 8813), RFC 5758 (none verified), RFC 8017 (5, of which **erratum 5154** misprints the
  `sha224WithRSAEncryption` row as SHA-256; pinned by `algorithms.oid_table`), RFC 8032 (6, of which 5519
  and 5968 fix the range of S and 5930 is a missing `raise` in the reference `verify()`; enforced in
  `sigwire[verify]`) and RFC 8410 (4, updated by RFC 9295).

## 4. Deliberate non-goals

| Non-goal | Status | Revisit when |
|---|---|---|
| a certificate parser of its own: pkix takes DER and refuses anything else, while the codec and the certificate structures belong to `asn1core` | `[no]` | a named document requires pkix to own a codec |
| any private-key operation inside `pkix/`, signing included: where a test needs a certificate signed, the signature comes from `cryptography`, which stays a dev dependency | `[no]` | a named document requires pkix to issue a certificate |
| ACME, CMP or any issuance protocol: enrollkit asks pkix whether the result is acceptable | `[no]` | a named document requires it |
| the CA/Browser Forum baseline requirements, which are a policy profile built on top, not this algorithm | `[no]` | a named document requires it |

**One row left this table on 2026-11-07 and it is recorded here rather than deleted.** "crypto
primitives of any kind" was listed above, with "a named document requires it" as the condition to
revisit. That condition is not met and no one is pretending it is: no document requires pkix to
write its own arithmetic, because RFC 5280 is indifferent to how a signature is checked. The work
became the M2 obligation `validity.check_signature()` by a maintainer decision to carry no runtime
dependency, on the reasoning in [docs/strategy.md](docs/strategy.md) — verification has no secret
input, digests and modular exponentiation are standard library, and a verifier's honest test corpus
is signatures that other implementations produced. The sentence that previously justified the
non-goal ("the one thing this project must not write itself") is corrected in `README.md` in the
same commit, because leaving it standing would make the two documents disagree about the project.

## 5. Open questions

- **Resolved 2026-11-13: `anchors` against M2.** The question was whether to write a throwaway
  `cryptography` bridge so `TrustAnchor.verify()` could check a signature before M2. Neither happened: M2's
  signature check was written instead (`validity.check_signature`, through `sigwire[verify]`), `anchors` was
  re-based onto `asn1core` in the same change, and `cryptography` is no longer imported by anything in
  `pkix/`. RFC 5280 section 6.1.1(d) does not require an anchor's own signature to verify, so `load_anchor`
  still loads a certificate whose self-signature does not check and records `self_signed` instead.
- **Answered 2026-11-13 (Round 3 above): section 6.1.4(k) lets an application reject a v1 or v2
  intermediate, and pkix does.** The question as first written: **a version 1 certificate carries no basic constraints extension at all**, and RFC 5280 §4.2.1.9
  phrases its prohibition for the case where the extension "is not present in a *version 3*
  certificate". Read closely, that sentence does not reach a v1 issuer, so the text does not say
  whether a v1 CA certificate may serve as a path member. pkix's answer is refusal (fail closed)
  until a reachable source says otherwise; the alternative — treating silence as permission — lets a
  v1 document into a path on a reading nobody verified.
- **Whether a verifier must reject a public key that is not on the curve, or not in the prime-order
  subgroup, is not a quoted MUST here.** RFC 5480 §4 raises it in lower case and attributes the
  choices to SP 800-56A, and SEC1 §2.3.3, X9.62 and FIPS 186-3 are not reachable from this
  environment. The point is validated, by `sigwire[verify]`, which raises for one that is off the curve;
  pkix reports that as `MalformedAlgorithm` (`test_an_ec_key_off_the_curve_is_malformed_not_a_verdict`).
  The decision is pkix's and sigwire[verify]'s, not the specification's, and a subgroup check beyond that is
  not made.
- **RSA-PSS salt length when the parameters do not pin it.** For a *signature*, RFC 4055 §3.1 makes
  the parameters mandatory in the signatureAlgorithm and gives `saltLength` a default of 20, so the
  salt length is always known and `check_signature` passes exactly that number to `sigwire[verify]`, never its
  "auto" mode (`test_pss_parameters_are_read_with_their_defaults`). What stays open is the
  restriction an `id-RSASSA-PSS` *key* carries (RFC 4055 §3.3), which is row `algorithms.rsassa_pss_key`
  (done 2026-11-14).
- **MS-CTL remains unreachable** (M7); MS-CAB was found on 2026-11-14 and `cab.member()` is done. The dead
  ends are tabulated above so the next attempt starts past them.

## 6. Publication checklist

- [ ] every `[ ]` row above either `[ok]` or moved to a named later milestone
- [ ] `docs/research.md` claims re-verified and the dated ones either promoted or deleted
- [ ] interoperability evidence recorded in `docs/` against a non-Python implementation
- [ ] `tools/check_dist.py` proves the wheel ships the fixtures the README promises
- [ ] version 0.1.0 tagged, trusted publisher configured, README badges uncommented

## Board projection

`python -m projecthub sync --check` (the retired `sdk-forge/sync_roadmap.py` was its predecessor)
projects section 1 onto GitHub issues, collected on Project V2 **#2 "Protocol SDK portfolio"**. Counts as the
matrix stands on 2026-11-13: **36 rows** in section 1, of which 8 `[ok]`, 1 `[part]` and 27 `[ ]`, plus the 4
`[no]` non-goals of section 4, which are decisions and not work and are not filed.

A live read, `python -m projecthub sync --check --project pkix` on 2026-11-13, reports **36 rows, 10 rows with
issues, 20 drift items**: 19 are open rows with no issue (the rows added today) and 1 is
`validity.check_validity()`, which is now `[ok]` while issue #297 is still open. The five new `[ok]` rows
have no issue and are not drift. The previous count in this paragraph, **12 items** read through the hosted
GitHub MCP server on 2026-11-07, was stale because M1's rows closed afterwards. Rows with no issue are filed
by `projecthub sync --apply`, and closing #297 is the same run's job.
Neither write was made from here. The numbers here are a dated snapshot and not a live
count: the board is the live view and this file is the source of truth, because a board cannot refuse a row
that claims `[ok]` without a test, and `tests/test_roadmap_rows.py` can (it now checks that the named test
exists, which it did not before 2026-11-13).
