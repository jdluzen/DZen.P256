# DZen.P256

A pure managed C# implementation of **NIST P-256 (secp256r1)** field, scalar,
and elliptic-curve group arithmetic. It provides the prime-order group
backend needed by protocols such as RFC 9591 FROST.

[![NuGet](https://img.shields.io/nuget/v/DZen.P256)](https://www.nuget.org/packages/DZen.P256)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue)](LICENSE.txt)
[![.NET 8](https://img.shields.io/badge/.NET-8.0-blue)](https://dotnet.microsoft.com)

---

## What it does

- Fixed-width arithmetic in the P-256 coordinate and scalar fields.
- Canonical 32-byte big-endian scalar encoding, arithmetic, inversion,
  CSPRNG sampling, and arbitrary-width modular reduction.
- Point addition, subtraction, doubling, negation, and multiplication.
- Strict SEC 1 compressed/uncompressed encoding and decoding, including the
  single-byte infinity representation for general group operations.
- Published RFC 5903 key-agreement group values, RFC 6979 public-key and
  nonce-point multiplication values, and all RFC 9591 Appendix E.4 intermediate
  and final values exercised through the backend.

The curve is defined by **NIST SP 800-186** and **SEC 2 section 2.4.2**, not a
standalone P-256 algorithm RFC. Encodings and public-point validation follow
**SEC 1 sections 2.3.3, 2.3.4, and 3.2.2.1**.

This package is a **group backend**, not an ECDSA, ECDH protocol, TLS, or FROST
implementation. The vector tests exercise the relevant group operations from
those protocols without claiming their complete implementation. No native
libraries, external runtime packages, or `BigInteger` secret arithmetic are used.

---

## Hardware acceleration

The field, scalar, and point implementations are **scalar only**. They use
64-bit limbs with `UInt128` intermediates and Montgomery reduction. Point
multiplication has a fixed 256-bit double-and-add schedule with masked
selection, including equal-point, inverse-point, and infinity cases. There
are no SIMD intrinsics, secret-indexed tables, or vectorized dispatch paths.

---

## Installation

The package ID is `DZen.P256`; the prepared version is `1.0.0`.
Package preparation does not imply publication to NuGet.org.

```powershell
dotnet add package DZen.P256 --version 1.0.0
```

The library targets **.NET 8.0** and is consumable from newer .NET targets.
It has no third-party runtime dependencies. For adjacent source development,
consumers can reference `src\DZen.P256\DZen.P256.csproj` directly.

---

## API

| Type | Operations |
| --- | --- |
| `FieldElement` | Canonical 32-byte big-endian encoding; arithmetic, inversion, square roots |
| `Scalar` | Canonical 32-byte big-endian encoding; arithmetic, inversion, reduction, sampling |
| `P256Point` | `Identity`, `Generator`, `MultiplyGenerator`, `Multiply`, `TryFromBytes`, affine coordinates, group operations |

All types are in namespace `DZen.P256`. Field/scalar defaults are zero;
`default(P256Point)` is invalid and throws on group operations.
Point encodings are 33 bytes compressed, 65 bytes uncompressed, or `00` for
infinity. Hybrid, noncanonical, off-curve, and incorrectly sized encodings
are rejected. Cofactor one means every valid finite curve point belongs to
the prime-order group.

**FROST callers must require the compressed 33-byte form and reject
`IsIdentity`** as mandated by RFC 9591. Group arithmetic itself accepts
identity. Scalar reduction never clamps; canonical parsing never reduces.
`FromBytesModOrder` accepts any-length big-endian input, including empty
(zero), and supports the 48-byte hash-to-field output required by FROST.
`FromWideBytes` requires exactly 64 bytes.

`Scalar.Random` samples uniformly from zero through order minus one. Callers
needing a private key must resample zero. Span writers require sufficient
space and leave trailing bytes untouched; infinity writes only one byte.
Hashing value types is deliberately unsupported.

---

## Usage

```csharp
using DZen.P256;

Scalar scalar = Scalar.FromUInt64(7);
P256Point point = P256Point.MultiplyGenerator(scalar);
byte[] encoded = point.ToBytes(); // SEC 1 compressed

if (!P256Point.TryFromBytes(encoded, out var decoded) || decoded.IsIdentity)
    throw new InvalidOperationException("Invalid protocol point");

P256Point result = decoded.Multiply(Scalar.FromUInt64(3));
P256Point sum = point + result;
```

This demonstrates group arithmetic, not a complete key exchange. Applications
must use a specified protocol, authenticate peers and parameters, apply the
protocol's KDF/hash rules, and enforce private-key validity.

For [VAPID (RFC 8292)](https://www.rfc-editor.org/rfc/rfc8292), a nonzero
P-256 private scalar and its corresponding generator multiple form a valid
key pair. Encode the public point in uncompressed SEC 1 form
(`ToBytes(compressed: false)`) and base64url-encode it for VAPID. This package
does not implement ECDSA, ES256 JWT signing, or the VAPID protocol; use a
separate implementation for those steps. Keep the VAPID key separate from
message-encryption keys.

---

## Security considerations

**Automated review only; no independent cryptographic audit.** Fixed-width,
fixed-schedule source code is not a constant-time guarantee for .NET, its
JIT, or any particular processor. No formal verification, generated-code
timing review, or independent cryptographic audit has been performed.

Temporary scalar byte buffers used during multiplication are cleared on exit.
This is best effort, not guaranteed erasure: value-type copies, registers,
stack frames, and caller-owned keys may remain. Callers must protect and clear
their own secret arrays. Point decoding and affine-coordinate operations
include public validity checks; do not treat parsing as secret-data masking.
Published vectors and differential tests establish functional behavior,
not security certification. See [SECURITY.md](SECURITY.md).

---

## Building from source

From this directory, using .NET SDK 10 and the .NET 8 and 10 runtimes:

```powershell
dotnet build .\DZen.P256.sln -c Release
dotnet test .\DZen.P256.sln -c Release
dotnet pack .\src\DZen.P256 -c Release -o .\artifacts
```

Tests run on both runtimes and include published vectors, an independent
`BigInteger` arithmetic oracle, boundary encodings, exceptional group cases,
and fixed-/variable-base differential checks against the platform P-256
provider. They require a platform with P-256 support.
Test vectors are checked in; tests need no network. Scripts in `tools`
regenerate RFC JSON fixtures from the cited RFC text downloads.

### RustCrypto interoperability

`RustCryptoInteropTests` compares the backend with deterministic inputs and
outputs generated independently by RustCrypto `p256` 0.13.2. It covers field
and scalar arithmetic, inversion, square roots, wide scalar reduction, point
arithmetic and multiplication, compressed/uncompressed SEC 1 encodings,
identity, and valid and invalid encodings. The inputs include boundary values
and nontrivial SHA-256-derived values. This is differential testing of the
group backend, not a FROST or signature protocol test.

Run the checked-in vectors on both test target frameworks without Rust:

```powershell
dotnet test .\tests\DZen.P256.Tests\DZen.P256.Tests.csproj -c Release --filter FullyQualifiedName~RustCryptoInteropTests
```

To regenerate them, install Rust and Cargo; the first Cargo build needs access
to crates.io (or a populated Cargo cache). From this directory:

```powershell
cargo build --release --locked --manifest-path .\tools\p256-interop\Cargo.toml
cargo run --release --quiet --locked --manifest-path .\tools\p256-interop\Cargo.toml |
    Set-Content -Encoding utf8 .\tests\DZen.P256.Tests\Vectors\rustcrypto-p256.json
```

The locked Rust dependencies and generator are in `tools\p256-interop`.
Fixtures are deterministic; review changes after regeneration.

---

## References

- [NIST SP 800-186](https://doi.org/10.6028/NIST.SP.800-186): P-256 parameters.
- [SEC 2 v2](https://www.secg.org/sec2-v2.pdf), section 2.4.2: secp256r1.
- [SEC 1 v2](https://www.secg.org/sec1-v2.pdf): point arithmetic and encoding.
- [RFC 5903](https://www.rfc-editor.org/rfc/rfc5903), section 8.1: group vectors.
- [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979), Appendix A.2.5:
  public-key and ten nonce-point vectors (not ECDSA implementation coverage).
- [RFC 9591](https://www.rfc-editor.org/rfc/rfc9591), section 6.4 and Appendix E.4:
  FROST backend requirements and integration vector.
- [RFC 9380](https://www.rfc-editor.org/rfc/rfc9380), section 5.3.1:
  test-harness hash expansion for the FROST vector, not a public hash-to-curve API.

---

## License

Project code is licensed under [Apache-2.0](LICENSE.txt).
Specifications and factual vector sources are identified in [NOTICE.txt](NOTICE.txt).
