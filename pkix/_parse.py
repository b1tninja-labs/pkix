"""How pkix reads a certificate: strict DER, with one deliberate exception for repeated extensions.

`asn1core.parse_certificate` refuses a certificate that carries an extension more than once
(RFC 5280 section 4.2: "A certificate MUST NOT include more than one instance of a particular
extension"), since asn1core dk.ext-duplicate. pkix refuses the same certificates, but at the place
its callers have always been told about it: path validation reports step `4.2 extension
uniqueness` for the certificate that carries it, a service-identity check answers "no match" with
the reason, and a trust anchor fails the path at `extension syntax`. To keep those answers, a
certificate whose *only* fault is a repeated extension is re-read with `lenient_values=True`, and
accepted only when every defect asn1core recorded is that one. Any other value fault still fails
the strict read, so leniency never reaches an alphabet violation or a malformed time.
"""

from __future__ import annotations

import asn1core

__all__ = ["DUPLICATE_EXTENSION", "parse_certificate"]

DUPLICATE_EXTENSION = "duplicate-extension"


def parse_certificate(der: bytes) -> asn1core.Certificate:
    """`asn1core.parse_certificate(der)`, except that a repeated extension is left for pkix to refuse.

    Raises what asn1core raises for every other fault, and for a repeated extension that comes with
    any other defect.
    """
    try:
        return asn1core.parse_certificate(der)
    except asn1core.CertificateError as exc:
        if getattr(exc, "rule", None) != DUPLICATE_EXTENSION:
            raise
        lenient = asn1core.parse_certificate(der, lenient_values=True)
        if not lenient.defects or any(d.rule != DUPLICATE_EXTENSION for d in lenient.defects):
            raise
        return lenient
