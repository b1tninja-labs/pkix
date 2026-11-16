"""Extended key usage along a path, under a verifier's policy: opt-in, and not RFC 5280.

RFC 5280 section 6 has no extended key usage step, and section 4.2.1.12 paragraph 1 expects the
extension "in general" only in end entity certificates, so an intermediate's EKU limiting the leaves
below it is a choice some verifiers make. This module answers, for a path and a purpose, what a named
verifier's policy would say, and never what RFC 5280 requires: `result.path_walk` does not call it.

Placeholder until the `usage.path_permits_purpose()` row in ROADMAP.md lands.
"""

from __future__ import annotations

from typing import Any

__all__ = [
    "path_permits_purpose",
]


def path_permits_purpose(*args: Any, **kwargs: Any) -> Any:
    """Whether every certificate's extended key usage permits a purpose, under a verifier's model.

    Not implemented yet. See the `usage.path_permits_purpose()` row in ROADMAP.md: RFC 5280 sec. 4.2.1.12
    paragraphs 7 to 9, and the Go and OpenSSL behaviour the row cites. Raises on purpose so nothing
    downstream mistakes it for working code.
    """
    raise NotImplementedError(
        "path_permits_purpose() is not implemented: ROADMAP.md row usage.path_permits_purpose()"
    )
