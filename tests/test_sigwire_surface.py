"""Row `deps.sigprim_pin`: the part of `sigwire[verify]` that pkix calls, pinned by name, kind and signature.

`sigwire` is an unpublished sibling checkout, so nothing on an index holds it to a version. CI checks it
out at an explicit commit (`.github/workflows/ci.yml`), and moving that commit is a deliberate edit; this
file is what makes the edit safe. A sigwire change that would break a call in `pkix/` fails here with a
message naming the symbol, instead of surfacing as an `AttributeError` or `TypeError` deep inside a
path walk, or as a policy rule that silently stops matching.

`test_the_pinned_table_covers_every_sigwire_name_pkix_uses` keeps the table honest in the other
direction: a new `sigwire.verify.*` reference in `pkix/` that nobody added here fails the suite.
"""

from __future__ import annotations

import collections.abc
import hashlib
import inspect
import pathlib
import re
from typing import Any

import pytest
import sigwire.verify

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Each callable pkix reaches, with the shape of the call it makes there: how many arguments it passes
# by position and which it passes by keyword. Binding that shape against the live signature is the
# check, so a renamed keyword, a positional parameter made keyword-only, a new required parameter or
# a removed one all fail, while a new optional parameter does not.
CALLS: dict[str, tuple[int, tuple[str, ...], str]] = {
    # (positional count, keyword names, where pkix makes the call)
    "rsa.verify_pkcs1v15": (
        5,
        ("policy",),
        "pkix/validity.py _verify (n, e, message, signature, hash_name)",
    ),
    "rsa.verify_pss": (
        5,
        ("salt_length", "mgf_hash", "policy"),
        "pkix/validity.py _verify (n, e, message, signature, hash_name)",
    ),
    "ecdsa.verify": (
        6,
        ("hash_name", "policy"),
        "pkix/validity.py _verify (curve, x, y, digest, r, s)",
    ),
    "dsa.verify": (
        7,
        ("hash_name", "policy"),
        "pkix/validity.py _verify (p, q, g, y, digest, r, s)",
    ),
    "eddsa.verify_ed25519": (
        3,
        ("policy",),
        "pkix/validity.py _verify (public, message, signature)",
    ),
    "eddsa.verify_ed448": (3, ("policy",), "pkix/validity.py _verify (public, message, signature)"),
    "mldsa.verify_mldsa44": (
        3,
        ("policy",),
        "pkix/validity.py _verify (public, message, signature)",
    ),
    "mldsa.verify_mldsa65": (
        3,
        ("policy",),
        "pkix/validity.py _verify (public, message, signature)",
    ),
    "mldsa.verify_mldsa87": (
        3,
        ("policy",),
        "pkix/validity.py _verify (public, message, signature)",
    ),
    "ecdsa.decompress": (2, (), "pkix/_algorithms.py decode_public_key (curve, point)"),
    "hashes.lookup": (1, (), "pkix/validity.py _verify (hash_name), then .digest(message)"),
    # The tests build a narrowed policy positionally: Policy(name, rules, source).
    "Policy": (3, (), "tests/test_algorithms_ed448_compressed.py"),
}

EXCEPTIONS = ("PolicyRefusal", "Unsupported", "MalformedInput")
POLICIES = ("DEFAULT", "LEGACY")
# `pkix/validity.py` looks rules up by these names to report a deprecated hash; a renamed key would
# not raise, it would quietly stop flagging deprecation, so each must still name a rule.
RULE_NAMES = (
    "RSA_PKCS1V15",
    "RSA_PSS",
    "ECDSA",
    "ED25519",
    "ED448",
    "ML_DSA_44",
    "ML_DSA_65",
    "ML_DSA_87",
    "DSA",
)

# Every name under `sigwire.verify` that the table above vouches for, plus the submodules on the way.
PINNED: frozenset[str] = frozenset(
    {*CALLS, *EXCEPTIONS, *POLICIES, *(f"policy.{n}" for n in RULE_NAMES)}
    | {"rsa", "ecdsa", "dsa", "eddsa", "mldsa", "hashes", "policy"}
)


def resolve(dotted: str) -> Any:
    """`sigwire.verify.<dotted>`, failing with the symbol's name rather than a bare AttributeError."""
    target: Any = sigwire.verify
    walked = "sigwire.verify"
    for part in dotted.split("."):
        walked = f"{walked}.{part}"
        if not hasattr(target, part):
            pytest.fail(f"sigwire surface: {walked} no longer exists, and pkix uses it")
        target = getattr(target, part)
    return target


@pytest.mark.parametrize("name", sorted(CALLS))
def test_each_called_symbol_accepts_the_call_pkix_makes(name: str) -> None:
    positional, keywords, where = CALLS[name]
    target = resolve(name)
    assert callable(target), f"sigwire surface: sigwire.verify.{name} is no longer callable"
    signature = inspect.signature(target)
    try:
        signature.bind(*([None] * positional), **dict.fromkeys(keywords))
    except TypeError as exc:
        pytest.fail(
            f"sigwire surface: sigwire.verify.{name}{signature} no longer accepts "
            f"{positional} positional argument(s) and keyword(s) {list(keywords)}, "
            f"as {where} calls it: {exc}"
        )
    for keyword in keywords:
        kind = signature.parameters[keyword].kind
        assert kind is not inspect.Parameter.VAR_KEYWORD, keyword
        assert kind in (inspect.Parameter.KEYWORD_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD), (
            f"sigwire surface: sigwire.verify.{name} parameter {keyword!r} is {kind.description}"
        )


@pytest.mark.parametrize(
    "name",
    [
        "rsa.verify_pkcs1v15",
        "rsa.verify_pss",
        "ecdsa.verify",
        "dsa.verify",
        "eddsa.verify_ed25519",
        "eddsa.verify_ed448",
        "mldsa.verify_mldsa44",
        "mldsa.verify_mldsa65",
        "mldsa.verify_mldsa87",
    ],
)
def test_each_verifier_still_answers_a_bool(name: str) -> None:
    """`pkix/validity.py` treats the return value as the verdict: `if not valid: raise SignatureInvalid`."""
    annotation = inspect.signature(resolve(name)).return_annotation
    assert annotation in (bool, "bool"), (
        f"sigwire surface: sigwire.verify.{name} now returns {annotation!r}, not bool"
    )


def test_hash_lookup_returns_an_object_whose_digest_is_the_named_hash() -> None:
    algorithm = resolve("hashes.lookup")("sha256")
    assert callable(getattr(algorithm, "digest", None)), (
        "sigwire surface: sigwire.verify.hashes.lookup(...) result has no digest() method"
    )
    assert algorithm.digest(b"pkix") == hashlib.sha256(b"pkix").digest()


@pytest.mark.parametrize("name", EXCEPTIONS)
def test_each_caught_error_is_still_an_exception_class(name: str) -> None:
    """`pkix/validity.py` translates these three into its own errors; anything else escapes untranslated."""
    target = resolve(name)
    assert isinstance(target, type), f"sigwire surface: sigwire.verify.{name} is not a class"
    assert issubclass(target, Exception), (
        f"sigwire surface: sigwire.verify.{name} is not an Exception"
    )


@pytest.mark.parametrize("name", POLICIES)
def test_each_named_policy_is_a_policy_with_rules(name: str) -> None:
    """`DEFAULT` and `LEGACY` are default arguments and annotations throughout `pkix/`."""
    policy_class = resolve("Policy")
    assert isinstance(policy_class, type), "sigwire surface: sigwire.verify.Policy is not a class"
    policy = resolve(name)
    assert isinstance(policy, policy_class), (
        f"sigwire surface: sigwire.verify.{name} is not a sigwire.verify.Policy"
    )
    assert isinstance(getattr(policy, "rules", None), collections.abc.Mapping), (
        f"sigwire surface: sigwire.verify.{name}.rules is not a mapping"
    )


@pytest.mark.parametrize("name", RULE_NAMES)
def test_each_rule_name_still_names_a_rule_with_deprecated_hashes(name: str) -> None:
    key = resolve(f"policy.{name}")
    assert isinstance(key, str), f"sigwire surface: sigwire.verify.policy.{name} is not a str"
    for policy_name in POLICIES:
        rules = resolve(policy_name).rules
        assert key in rules, (
            f"sigwire surface: sigwire.verify.{policy_name}.rules has no {key!r} "
            f"(sigwire.verify.policy.{name}), so pkix would stop reporting deprecated hashes for it"
        )
        assert isinstance(rules[key].deprecated_hashes, collections.abc.Collection), (
            f"sigwire surface: sigwire.verify.{policy_name}.rules[{key!r}].deprecated_hashes is gone"
        )


def test_the_pinned_table_covers_every_sigwire_name_pkix_uses() -> None:
    """Scans `pkix/` for `sigwire.verify.<name>` so a new use cannot slip past the pin unrecorded."""
    used: set[str] = set()
    for source in sorted((ROOT / "pkix").rglob("*.py")):
        text = source.read_text(encoding="utf-8")
        for match in re.finditer(r"\bsigwire\.verify((?:\.[A-Za-z_]\w*)+)", text):
            used.add(match.group(1)[1:])
        # Only `import sigwire.verify` is scanned for; a `from sigwire... import` would hide names.
        assert not re.search(r"^\s*from\s+sigwire\b", text, re.MULTILINE), (
            f"{source.relative_to(ROOT)} imports from sigwire by name; spell it sigwire.verify.<name> "
            "so this scan sees it"
        )
    unpinned = sorted(used - PINNED)
    assert not unpinned, f"pkix uses sigwire.verify names this file does not pin: {unpinned}"
