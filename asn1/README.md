# Verified ASN.1 DER & X.509v3 Certificate Inspector (`asn1.der`, `asn1.x509`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation ITU-T X.690 DER parser and RFC 5280 X.509v3 certificate inspector written in pure Rhenium and certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, `domain_step=0`, freestanding object files with zero external runtime dependencies).

## Modules

- **`asn1.der` (`asn1_der.rhn`):**
  - Zero-allocation cursor (`DerCursor`) parsing DER TLV structures (`DerTlv`) with mathematically enforced X.690 DER canonicality:
    - Rejects BER indefinite lengths (`0x80`) and reserved length byte (`0xFF`).
    - Rejects non-minimal long-form lengths (leading `0x00` or values `< 128`) and length > remaining input.
    - Enforces canonical high-tag-number base-128 encoding (rejects tag `< 31` in long form, leading `0x80`, and `u32` overflow).
    - Rejects constructed encodings of DER-primitive universal tags (and primitive encodings of `SEQUENCE`/`SET`/`EXTERNAL`/`EMBEDDED PDV`/`CHARACTER STRING`, plus universal tag `0` EOC) directly in `der_read_tlv`.
    - Atomic cursor rollback on error across all typed DER readers so callers probing optional ASN.1 fields never observe a skipped element.
    - Validates `BOOLEAN` (`0x00`/`0xFF` only), minimal two's-complement `INTEGER` padding (arbitrary span, `u64`, and signed `i64` including `INT64_MIN`), `BIT STRING` unused bits (`0..7`) and zeroed pad bits, `OBJECT IDENTIFIER` minimal base-128 sub-identifiers with `u64` overflow rejection and arc decoding, and strict Gregorian calendar-validated `UTCTime` (`YYMMDDHHMMSSZ`) and `GeneralizedTime` (`YYYYMMDDHHMMSS[.f+]Z`) with exact UTC Unix epoch `i64` conversion.
- **`asn1.x509` (`asn1_x509.rhn`):**
  - Zero-allocation X.509v3 certificate inspector returning offset/length `X509Span` slices directly into the caller's DER buffer:
    - Extracts `tbsCertificate` raw TLV bytes (for signature verification), `version` (`1`/`2`/`3`), `serialNumber`, `signature` `AlgorithmIdentifier` (enforcing exact byte-for-byte DER equality between inner `tbsCertificate.signature` and outer `Certificate.signatureAlgorithm`), structurally validated `Issuer`/`Subject` raw DER `Name` spans, `Validity` UTC epoch timestamps (`notBefore <= notAfter`, rejecting fractional seconds per RFC 5280 §4.1.2.5.2), `SubjectPublicKeyInfo` (full TLV, algorithm OID/params, raw public key bytes), and outer `signatureValue`.
    - Enforces strict DER `DEFAULT` omission (rejects explicit `[0] INTEGER 0` for v1, explicit `critical = FALSE`, explicit `BasicConstraints.cA = FALSE`), version-gated field order (`issuerUniqueID`/`subjectUniqueID` require v2+, `extensions` requires v3), and RFC 5280 §4.1.2.6 subject rules (CA certificates MUST have a non-empty Subject; end-entity certificates with an empty Subject MUST carry a critical SAN).
    - Rejects **all** duplicate extension OIDs across the certificate (up to 64 extensions), parses `BasicConstraints` (`isCA`, `pathLen`, rejecting `pathLen` when `!isCA`), `KeyUsage` (9-bit RFC 5280 bitmask enforcing X.690 §11.2.2 named-bit-string minimality), and `SubjectAltName` (array fill + streaming `rhn_x509_next_san` cursor, rejecting embedded NUL/spaces/CTLs/non-ASCII in DNS entries, non-4/16-byte IP addresses, empty `directoryName`, and malformed `otherName`/`x400Address`/`ediPartyName`), and counts unrecognized critical extensions (callers performing RFC 5280 §6.1.4 path validation MUST reject certificates with `unknown_critical_count > 0`). All output structs are zeroed on error.

## C ABI & Limits

- Maximum DER input buffer length: **16 MiB** (`16,777,216` bytes).
- Maximum X.509 extensions per certificate: **64**.
- Both `asn1_der.h` and `asn1_x509.h` can be included in the same C/C++ translation unit without symbol or struct collisions, and every `rhn_*` function ships with a `<sym>_checked` `--checked-exports` boundary wrapper.

## Build, Certify & Test

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option.
