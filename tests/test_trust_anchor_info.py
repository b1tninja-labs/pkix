"""RFC 5914 TrustAnchorInfo as a trust anchor source, and its CertPathControls in the path walk.

ROADMAP row `anchors.tainfo`. RFC 5914 sec. 2 defines TrustAnchorInfo (pubKey, keyId, optional
taTitle, certPath, exts), sec. 2.5 its CertPathControls (taName, certificate [0], policySet [1],
policyFlags [2], nameConstr [3], pathLenConstraint [4], IMPLICIT tags per the sec. A.1 module), and
sec. 3 the TrustAnchorChoice that wraps it. RFC 5937 sec. 2 says the CertPathControls "MUST be
processed ... in all cases", so unlike the extensions of an anchor certificate they apply even with
`enforce_trust_anchor_constraints=False`.

Every TrustAnchorInfo here is built with `asn1core.build`; the path certificates come from
`builders`, whose single P-256 key signs everything, so the TrustAnchorInfo's pubKey is that key.
"""

from __future__ import annotations

import datetime

import asn1core.build as b
import pytest
from builders import KEY, certificate
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID

from pkix.anchors import (
    anchor_controls,
    load_anchor,
    load_trust_anchor_choice,
    load_trust_anchor_info,
)
from pkix.errors import MalformedTrustAnchor, PkixError, UnusableTrustAnchor
from pkix.result import PathInputs, path_walk, validate

AT = datetime.datetime(2025, 6, 1, tzinfo=datetime.UTC)
ON = PathInputs(allow_unchecked_revocation=True)
OFF = PathInputs(enforce_trust_anchor_constraints=False, allow_unchecked_revocation=True)
SPKI = KEY.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
KEY_ID = bytes(range(20))
P1 = "2.16.840.1.101.3.2.1.48.1"
P2 = "2.16.840.1.101.3.2.1.48.2"
CONTROLS_STEP = "6.1.1 trust anchor controls (RFC 5937 sec. 3.2)"

CA_USAGE = x509.KeyUsage(
    digital_signature=False,
    content_commitment=False,
    key_encipherment=False,
    data_encipherment=False,
    key_agreement=False,
    key_cert_sign=True,
    crl_sign=True,
    encipher_only=False,
    decipher_only=False,
)
CA = [(x509.BasicConstraints(ca=True, path_length=None), True), (CA_USAGE, True)]


def org(o: str, cn: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, o),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


ROOT = org("Example", "Root")


def cert_path(
    name: x509.Name = ROOT,
    *,
    cert: bytes | None = None,
    policy_set: tuple[str, ...] | None = None,
    flags: tuple[int, ...] | None = None,
    name_constr: x509.NameConstraints | None = None,
    path_len: int | None = None,
) -> bytes:
    """CertPathControls, RFC 5914 sec. 2.5, with the IMPLICIT tags of the sec. A.1 module."""
    policies = None
    if policy_set is not None:
        infos = [x509.PolicyInformation(x509.ObjectIdentifier(p), None) for p in policy_set]
        policies = b.implicit(1, x509.CertificatePolicies(infos).public_bytes())
    return b.sequence(
        name.public_bytes(),
        None if cert is None else b.implicit(0, cert),
        policies,
        None if flags is None else b.implicit(2, b.named_bit_string(flags)),
        None if name_constr is None else b.implicit(3, name_constr.public_bytes()),
        None if path_len is None else b.implicit(4, b.integer(path_len)),
    )


def ta_info(
    controls: bytes | None,
    *,
    spki: bytes = SPKI,
    key_id: bytes = KEY_ID,
    title: str | None = None,
    exts: bytes | None = None,
    version: int | None = None,
) -> bytes:
    """TrustAnchorInfo, RFC 5914 sec. 2. `version` is written only when given, to test refusal."""
    return b.sequence(
        None if version is None else b.integer(version),
        spki,
        b.octet_string(key_id),
        None if title is None else b.utf8_string(title),
        controls,
        exts,
    )


def path_under(*sans: x509.GeneralName, leaf_extensions=(), inter_extensions=()):
    """leaf <- "Example CA" <- "Example Root" (the anchor), target first."""
    inter = certificate(org("Example", "CA"), ROOT, [*CA, *inter_extensions])
    extensions = [*leaf_extensions]
    if sans:
        extensions.append((x509.SubjectAlternativeName(list(sans)), False))
    return [certificate(org("Example", "Leaf"), org("Example", "CA"), extensions), inter]


def policies(*oids: str):
    infos = [x509.PolicyInformation(x509.ObjectIdentifier(o), None) for o in oids]
    return x509.CertificatePolicies(infos), False


def failure_of(result) -> str:
    assert result.failure is not None
    return f"{result.failure.step}: {result.failure.detail}"


DNS_EXAMPLE = x509.NameConstraints(
    permitted_subtrees=[x509.DNSName("example.com")], excluded_subtrees=None
)


# ---- RFC 5937 sec. 2: CertPathControls apply in all cases ---------------------------------------


def test_cert_path_controls_apply_even_when_enforcement_is_off():
    """RFC 5937 sec. 2: "Information appearing in the CertPathControls field of a TrustAnchorInfo
    object MUST be processed, ensuring enforcement of the constraints indicated by this field in all
    cases." nameConstr and pathLenConstraint both bind with enforceTrustAnchorConstraints FALSE."""
    anchor = load_trust_anchor_info(ta_info(cert_path(name_constr=DNS_EXAMPLE)))
    outside = path_under(x509.DNSName("www.evil.test"))
    for inputs in (ON, OFF):
        refused = path_walk(outside, anchor, AT, inputs)
        assert refused.status == "invalid"
        assert "not permitted" in failure_of(refused)
    short = load_trust_anchor_info(ta_info(cert_path(path_len=0)))
    for inputs in (ON, OFF):
        refused = path_walk(path_under(), short, AT, inputs)
        assert refused.status == "invalid"
        assert "path length" in failure_of(refused)
    # The step that applied them says where they came from.
    result = path_walk(path_under(x509.DNSName("www.example.com")), anchor, AT, OFF)
    assert result.valid
    (step,) = [s for s in result.steps if s.step == CONTROLS_STEP]
    assert "CertPathControls" in step.detail


def test_a_minimal_trust_anchor_info_validates_a_path_signed_by_its_key():
    """RFC 5914 sec. 2.2 and 2.5: pubKey is the key, taName the trusted issuer name of RFC 5280 sec.
    6.1.1(d). certPath with taName alone is the least that can validate a certificate."""
    anchor = load_trust_anchor_info(ta_info(cert_path(), title="Example Root"))
    assert anchor.spki == SPKI
    assert anchor.algorithm == "1.2.840.10045.2.1"  # id-ecPublicKey, RFC 5480 sec. 2.1.1
    assert anchor.parameters is not None  # the namedCurve
    assert anchor.key_id == KEY_ID
    assert anchor.title == "Example Root"
    assert anchor.certificate is None
    assert anchor.issuer.raw == ROOT.public_bytes()
    path = path_under()
    assert path_walk(path, anchor, AT, ON).valid
    assert path_walk(path, anchor, AT, OFF).valid
    found = validate(path[0], [anchor], AT, ON, intermediates=[path[1]])
    assert found.valid


def test_a_trust_anchor_info_without_cert_path_cannot_validate_certificates():
    """RFC 5914 sec. 2.5: when certPath is absent "the trust anchor cannot be used to validate the
    signature on an X.509 certificate"."""
    with pytest.raises(UnusableTrustAnchor, match="certPath"):
        load_trust_anchor_info(ta_info(None))


def test_ta_name_is_the_trusted_issuer_name():
    """RFC 5914 sec. 2.5: taName "is used to construct and validate an X.509 certification path";
    an intermediate issued under another name is not under this anchor, even with the same key."""
    anchor = load_trust_anchor_info(ta_info(cert_path(org("Other", "Root"))))
    refused = path_walk(path_under(), anchor, AT, ON)
    assert refused.status == "invalid"
    assert "6.1.3(a)(4) issuer name" in failure_of(refused)
    path = path_under()
    assert validate(path[0], [anchor], AT, ON, intermediates=[path[1]]).status == "invalid"
    with pytest.raises(MalformedTrustAnchor, match="empty"):
        load_trust_anchor_info(ta_info(cert_path(x509.Name([]))))


def test_name_constr_sets_the_initial_subtrees():
    """RFC 5914 sec. 2.5: nameConstr sets initial-permitted-subtrees and initial-excluded-subtrees."""
    nc = x509.NameConstraints(
        permitted_subtrees=[x509.DNSName("example.com")],
        excluded_subtrees=[x509.DNSName("private.example.com")],
    )
    anchor = load_trust_anchor_info(ta_info(cert_path(name_constr=nc)))
    assert path_walk(path_under(x509.DNSName("www.example.com")), anchor, AT, ON).valid
    excluded = path_walk(path_under(x509.DNSName("a.private.example.com")), anchor, AT, OFF)
    assert excluded.status == "invalid"
    assert "excluded" in failure_of(excluded)


def test_path_len_constraint_bounds_the_path():
    """RFC 5914 sec. 2.5 pathLenConstraint, set as max_path_length (RFC 5937 sec. 3.2)."""
    zero = load_trust_anchor_info(ta_info(cert_path(path_len=0)))
    direct = certificate(org("Example", "Leaf"), ROOT)
    assert path_walk([direct], zero, AT, OFF).valid  # no intermediate: the limit is not reached
    assert path_walk(path_under(), zero, AT, OFF).status == "invalid"
    one = load_trust_anchor_info(ta_info(cert_path(path_len=1)))
    assert path_walk(path_under(), one, AT, OFF).valid


def test_policy_set_and_policy_flags_become_the_policy_inputs():
    """RFC 5914 sec. 2.5: policySet is user-initial-policy-set, and the CertPolicyFlags bits are
    initial-policy-mapping-inhibit (0), initial-explicit-policy (1), initial-any-policy-inhibit (2)."""
    anchor = load_trust_anchor_info(ta_info(cert_path(policy_set=(P1,), flags=(0, 1, 2))))
    controls = anchor_controls(anchor, enforce_certificate_constraints=False)
    assert controls is not None
    assert controls.policies == frozenset({P1})
    assert controls.inhibit_policy_mapping
    assert controls.require_explicit_policy
    assert controls.inhibit_any_policy
    assert controls.from_cert_path_controls
    # requireExplicitPolicy with policySet {P1}: a path without policies fails, with P1 it passes,
    # with only P2 it fails, enforcement on or off.
    for inputs in (ON, OFF):
        bare = path_walk(path_under(), anchor, AT, inputs)
        assert bare.status == "invalid"
        assert "policy" in failure_of(bare)
        p1 = path_under(leaf_extensions=[policies(P1)], inter_extensions=[policies(P1)])
        assert path_walk(p1, anchor, AT, inputs).valid
        p2 = path_under(leaf_extensions=[policies(P2)], inter_extensions=[policies(P2)])
        assert path_walk(p2, anchor, AT, inputs).status == "invalid"
    # Flags absent: { FALSE, FALSE, FALSE } (RFC 5914 sec. 2.5), so the bare path is valid.
    loose = load_trust_anchor_info(ta_info(cert_path(policy_set=(P1,))))
    loose_controls = anchor_controls(loose, enforce_certificate_constraints=False)
    assert loose_controls is not None
    assert not loose_controls.require_explicit_policy
    assert path_walk(path_under(), loose, AT, OFF).valid


# ---- the embedded certificate ----------------------------------------------------------------


def _root(*extensions) -> bytes:
    return certificate(ROOT, ROOT, [*CA, *extensions]).raw


def test_an_embedded_certificate_that_agrees_is_kept():
    ski = x509.SubjectKeyIdentifier(KEY_ID)
    root = _root((ski, False))
    anchor = load_trust_anchor_info(ta_info(cert_path(cert=root)))
    assert anchor.certificate == root
    assert anchor.self_issued
    assert anchor.self_signed
    assert path_walk(path_under(), anchor, AT, ON).valid


def test_an_embedded_certificate_that_disagrees_with_pub_key_is_refused():
    """RFC 5914 sec. 2.5: with a certificate present, "the public key MUST exactly match the public
    key in the pubKey field" (and the subject taName, and the subjectKeyIdentifier keyId)."""
    other = ec.generate_private_key(ec.SECP256R1()).public_key()
    other_spki = other.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    with pytest.raises(MalformedTrustAnchor, match="pubKey"):
        load_trust_anchor_info(ta_info(cert_path(cert=_root()), spki=other_spki))
    with pytest.raises(MalformedTrustAnchor, match="taName"):
        load_trust_anchor_info(ta_info(cert_path(org("Other", "Root"), cert=_root())))
    wrong_ski = _root((x509.SubjectKeyIdentifier(b"\xff" * 20), False))
    with pytest.raises(MalformedTrustAnchor, match="keyId"):
        load_trust_anchor_info(ta_info(cert_path(cert=wrong_ski)))


def test_cert_path_controls_replace_the_certificate_extensions():
    """RFC 5914 sec. 2.5: the CertPathControls fields "replace values contained in a certificate";
    extensions of the certificate are "enforced only if there is no corresponding value"."""
    evil_only = x509.NameConstraints(
        permitted_subtrees=[x509.DNSName("evil.test")], excluded_subtrees=None
    )
    zero = (x509.BasicConstraints(ca=True, path_length=0), True)
    root = certificate(ROOT, ROOT, [zero, (CA_USAGE, True), (evil_only, True)]).raw
    # nameConstr and pathLenConstraint replace the certificate's nameConstraints and pathLen.
    replaced = load_trust_anchor_info(
        ta_info(cert_path(cert=root, name_constr=DNS_EXAMPLE, path_len=1))
    )
    assert path_walk(path_under(x509.DNSName("www.example.com")), replaced, AT, ON).valid
    # Without them, the certificate's extensions apply when enforced, and not when not.
    kept = load_trust_anchor_info(ta_info(cert_path(cert=root)))
    enforced = path_walk(path_under(x509.DNSName("www.example.com")), kept, AT, ON)
    assert enforced.status == "invalid"
    # Replacing one field leaves the others' extensions in force: pathLen 0 from the certificate.
    names_only = load_trust_anchor_info(ta_info(cert_path(cert=root, name_constr=DNS_EXAMPLE)))
    short = path_walk(path_under(x509.DNSName("www.example.com")), names_only, AT, ON)
    assert "path length" in failure_of(short)
    assert path_walk(path_under(x509.DNSName("www.example.com")), kept, AT, OFF).valid


def test_an_unrecognised_critical_ext_fails_the_path_only_when_enforced():
    """RFC 5937 sec. 2: with constraints enforced, a trust anchor with an unrecognised critical
    extension is rejected; when not enforced, the path MAY be accepted."""
    unknown = b.extension("1.3.6.1.4.1.55555.1", b.null(), critical=True).encode()
    anchor = load_trust_anchor_info(ta_info(cert_path(), exts=b.explicit(1, b.sequence(unknown))))
    refused = path_walk(path_under(), anchor, AT, ON)
    assert refused.status == "invalid"
    assert "1.3.6.1.4.1.55555.1" in failure_of(refused)
    assert path_walk(path_under(), anchor, AT, OFF).valid


# ---- refusal ---------------------------------------------------------------------------------


def test_a_version_is_refused():
    """RFC 5914 sec. 2.1 defines v1 only, and v1 is the DEFAULT, which DER never encodes (X.690
    sec. 11.5), so any encoded version is refused."""
    with pytest.raises(MalformedTrustAnchor, match=r"RFC 5914 sec\. 2\.1"):
        load_trust_anchor_info(ta_info(cert_path(), version=2))
    with pytest.raises(MalformedTrustAnchor, match="DEFAULT"):
        load_trust_anchor_info(ta_info(cert_path(), version=1))


def test_malformed_der_is_refused_with_a_pkix_error():
    good = ta_info(cert_path(name_constr=DNS_EXAMPLE))
    load_trust_anchor_info(good)
    for bad in (good[:-1], good[: len(good) // 2], good + b"\x00", b"", b"\x04\x00", b"\x30\x00"):
        with pytest.raises(MalformedTrustAnchor):
            load_trust_anchor_info(bad)
    # The key identifier and the public key swapped: misordered fields.
    swapped = b.sequence(b.octet_string(KEY_ID), SPKI, cert_path())
    with pytest.raises(MalformedTrustAnchor):
        load_trust_anchor_info(swapped)
    assert issubclass(MalformedTrustAnchor, PkixError)


def test_cert_path_controls_that_break_rfc_5914_are_refused():
    # "This bit MUST be set to FALSE if policySet is absent" (RFC 5914 sec. 2.5).
    with pytest.raises(MalformedTrustAnchor, match="requireExplicitPolicy"):
        load_trust_anchor_info(ta_info(cert_path(flags=(1,))))
    # A CertPolicyFlags bit RFC 5914 does not name.
    with pytest.raises(MalformedTrustAnchor, match="bit 3"):
        load_trust_anchor_info(ta_info(cert_path(flags=(3,))))
    # policyQualifiers "MUST NOT be included" (RFC 5914 sec. 2.5).
    cps = x509.CertificatePolicies(
        [x509.PolicyInformation(x509.ObjectIdentifier(P1), ["https://cps.example"])]
    )
    controls = b.sequence(ROOT.public_bytes(), b.implicit(1, cps.public_bytes()))
    with pytest.raises(MalformedTrustAnchor, match="policyQualifiers"):
        load_trust_anchor_info(ta_info(controls))
    # Fields out of order: pathLenConstraint [4] before nameConstr [3].
    misordered = b.sequence(
        ROOT.public_bytes(),
        b.implicit(4, b.integer(1)),
        b.implicit(3, DNS_EXAMPLE.public_bytes()),
    )
    with pytest.raises(MalformedTrustAnchor, match="misordered"):
        load_trust_anchor_info(ta_info(misordered))


# ---- TrustAnchorChoice, RFC 5914 sec. 3 --------------------------------------------------------


def test_trust_anchor_choice_reads_certificate_and_ta_info_and_refuses_tbs_cert_loudly():
    root = _root()
    assert load_trust_anchor_choice(root) == load_anchor(root)
    info = ta_info(cert_path(path_len=0))
    chosen = load_trust_anchor_choice(b.explicit(2, info))
    assert chosen == load_trust_anchor_info(info)
    tbs = load_anchor(root).tbs
    assert tbs is not None
    with pytest.raises(NotImplementedError, match="tbsCert"):
        load_trust_anchor_choice(b.explicit(1, tbs))
    with pytest.raises(MalformedTrustAnchor):
        load_trust_anchor_choice(b.explicit(3, info))
