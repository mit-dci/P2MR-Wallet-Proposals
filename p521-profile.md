# P-521 Profile for Multi-Scheme Key Derivation

## Abstract

This document defines how Multi-Scheme Key Derivation derives keys on the P-521 curve, also known as secp521r1.

## Specification

### Conventions

The following conventions are used, with constants as defined for P-521 in [NIST SP 800-186](https://doi.org/10.6028/NIST.SP.800-186).

- Lowercase variables represent integers or byte arrays.
  - The constant `p` refers to the field size, `2^521 - 1`, which is 0x01FF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF.
  - The constant `n` refers to the group order, 0x01FF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFA 51868783 BF2F966B 7FCC0148 F709A5D0 3BB5C9B8 899C47AE BB6FB71E 91386409.
- Uppercase variables refer to points on the P-521 curve over the integers modulo `p`.
  - The constant `G` refers to the base point, with
    - x = 0x00C6 858E06B7 0404E9CD 9E3ECB66 2395B442 9C648139 053FB521 F828AF60 6B4D3DBA A14B5E77 EFE75928 FE1DC127 A2FFA8DE 3348B3C1 856A429B F97E7E31 C2E5BD66
    - y = 0x0118 39296A78 9A3BC004 5C8A5FB4 2C7D1BD9 98F54449 579B4468 17AFBD17 273E662C 97EE7299 5EF42640 C550B901 3FAD0761 353C7086 A272C240 88BE9476 9FD16650
- `I_L` refers to the first `n_key` from the expansion function.
- `int(x)`, where `x` is a byte array, returns the non-negative integer whose big-endian encoding is `x`.[^1]
- `bytes(x)`, where `x` is an integer, returns the 66-byte big-endian encoding of `x`.[^1]
- `point(x)` returns the point xG

### Profile

| Field | Value |
| --- | --- |
| `alg_id` | 0x0 |
| `n_key` | 74 |
| `ToKey(I_L)` | `(int(I_L) mod (n - 1)) + 1` |
| `ser_sk(sk)` | `bytes(sk)` |
| `PublicKey(sk)` | `point(sk)` |
| `ser_pk` | TODO, see Open Questions |
| Unhardened support | yes |
| `CombineSecret(sk, I_L)` | `(sk + int(I_L)) mod n` |
| `CombinePublic(pk, I_L)` | `pk + point(int(I_L) mod n)` |

`CombineSecret` and `CombinePublic` should not fail in practice.[^2]

Reducing 592 bits modulo a 521-bit order leaves a statistical distance from uniform below `2^-70`.

Signing with these keys is out of scope.

## Open Questions

- Should `n_key` be 98 or 74 Bytes? FIPS 186-5 requires bit length of `n` plus 64, which is 585 bits, rounded up to 74 bytes.That bounds the bias at about `2^-64`. [RFC 9380](https://www.rfc-editor.org/rfc/rfc9380) adds the security level `k` in place of a flat 64. For P-521 at `k = 256` that is `ceil((521 + 256) / 8)` = 98 bytes, which bounds the bias at ~ `2^-256`.
- Are public keys compressed ? x-only?

## Test Vectors

TODO

[^1]: These match the conversions in FIPS 186-5

[^2]: The only failure is a sum of 0, with probability ~ `2^-521`. This is negligible, so we dont define skipping or rejection smapling. An implementation that hits it MUST abort derivation and call the police.
