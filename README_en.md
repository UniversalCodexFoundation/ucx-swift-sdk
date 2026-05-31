English | [中文](README.md)

<!--
  Unicodex Swift SDK README
  Language: English (technical terms preserved)
-->

# Unicodex Swift SDK

A **read-only reader** Swift implementation for `.ucx` novel containers: parse + integrity verification + Ed25519 two-layer signature verification (verify) + UCXE decryption (decrypt).

This SDK strictly follows the byte-level specification [`UCX-FORMAT.md`](../UCX-FORMAT.md) and the cross-language unified contract [`SDK-API.md`](../SDK-API.md), and passes the conformance tests (T1--T10) defined in `testdata/expected.json`.

Writing / signing / encryption are not implemented.

---

## Installation (SwiftPM)

Add the dependency to your `Package.swift`:

```swift
dependencies: [
    .package(path: "../sdk/swift")   // or point to a standalone published repository URL
],
targets: [
    .target(name: "YourApp", dependencies: [
        .product(name: "Unicodex", package: "Unicodex")
    ])
]
```

Build:

```bash
swift build
swift test    # run T1-T10 conformance tests
```

> Note: This SDK depends on [swift-crypto](https://github.com/apple/swift-crypto), [swift-certificates](https://github.com/apple/swift-certificates), [swift-asn1](https://github.com/apple/swift-asn1), and [ZIPFoundation](https://github.com/weichsel/ZIPFoundation). All of these are cross-platform (macOS / Linux / Windows) SwiftPM packages.

---

## Quick Start

```swift
import Unicodex

// 1) Open an archive (by path or in-memory bytes)
let archive = try UcxArchive.open("/path/to/book.ucx")
// or: let archive = try UcxArchive.openBytes(dataBytes)

// 2) Metadata and table of contents
print(archive.codex.title.main)          // "Sample Novel"
print(archive.codex.ucxId)               // "urn:ucx:..."
for ch in archive.chapters() {
    print(ch.title, ch.file, ch.path)    // "Chapter 1" "chapter-001.md" "content/chapter-001.md"
}

// 3) Read a chapter
let text = try archive.readChapterText("chapter-001.md")

// 4) Integrity verification (BLAKE3 vs MANIFEST, Base64 comparison)
let integrity = try archive.verifyIntegrity()
print(integrity.valid)                   // true

// 5) Signature verification (Ed25519 Layer1 + Layer2)
let sig = archive.verifySignatures()
print(sig.status)                        // .verified / .unsigned / .validWithWarnings / .invalid

// 6) Decrypt UCXE (module-level functions)
let key = Array("0123456789abcdef0123456789abcdef".utf8)   // 32 bytes
let ucxeBytes = try archive.readChapter("encrypted.md")
if Unicodex.isUcxe(ucxeBytes) {
    let plaintext = try Unicodex.decryptWithKey(ucxeBytes, key: key)
    // or passphrase mode:
    // let pt = try Unicodex.decryptWithPassphrase(ucxeBytes, passphrase: "...")
}
```

---

## Capabilities Matrix

`Unicodex.capabilities()` returns:

| Capability | Value | Description |
|------------|-------|-------------|
| `parse` | true | ZIP + JSON parsing |
| `integrity` | true | Built-in pure Swift BLAKE3 |
| `verifySignatures` | true | Ed25519 (swift-crypto) + X.509 (swift-certificates) two-layer signature verification |
| `decryptDirectKey` | true | AES-256-GCM / ChaCha20-Poly1305 (direct key) |
| `decryptPassphrase` | true | Argon2id / PBKDF2-HMAC-SHA256 + AEAD/CBC |
| `algorithms` | `["AES-256-GCM","AES-256-CBC","ChaCha20-Poly1305"]` | |
| `kdfs` | `["argon2id","pbkdf2"]` | |

This SDK achieves contract **Level 3 (full-featured)**.

### Algorithm / Library Mapping

| Feature | Implementation |
|---------|----------------|
| ZIP reading | Custom low-level ZIP parser `ZipReader` (with raw DEFLATE inflate `Inflate`), ensuring Layer2 byte-level access |
| BLAKE3 | Custom pure Swift `Blake3` (verified against official test vectors) |
| AES-256-GCM / ChaCha20-Poly1305 | swift-crypto `AES.GCM` / `ChaChaPoly` |
| AES-256-CBC | Custom pure Swift AES-256 decryption `Aes` + HMAC-SHA256 (swift-crypto) Encrypt-then-MAC |
| Ed25519 | swift-crypto `Curve25519.Signing` |
| X.509 / DER | swift-certificates `X509` + swift-asn1 |
| Argon2id | Custom pure Swift `Argon2` (based on custom `Blake2b`, RFC 9106; key output verified against reference implementation) |
| PBKDF2-HMAC-SHA256 | Custom `Pbkdf2` (based on swift-crypto HMAC) |
| Base64 / Hex / PEM | Foundation + custom `Encoding` |
| Unicode NFC | Foundation `precomposedStringWithCanonicalMapping` |

---

## Conformance Tests (T1--T10)

`Tests/UnicodexTests/ConformanceTests.swift` implements all T1--T10 from contract section 8, with assertions derived from `testdata/expected.json`:

- T1 codex fields, T2 chapters, T3 chapter body text, T4 BLAKE3 integrity (Base64)
- T5 signed archive -> `VERIFIED` (including signerId/subjectCn/fingerprint), T6 unsigned -> `UNSIGNED`
- T7 AES-GCM direct key, T8 ChaCha20 direct key, T9 Argon2id passphrase, T10 tampered -> `DecryptionError`

Also includes BLAKE3 test vector self-check and `capabilities()` verification.

Run: `swift test`.

---

## Limitations

- **Platform**: Requires an available Swift toolchain (macOS / Linux / Windows with Swift). swift-crypto/swift-certificates support is well-established on Apple platforms and Linux; Swift ecosystem on pure Windows is relatively new -- please verify that the above dependencies resolve on your target platform before building.
- **AES-256-CBC performance**: The CBC path uses a custom pure Swift AES implementation (without table-driven/hardware acceleration optimizations), making it slower for large file decryption; AEAD (GCM/ChaCha20) uses swift-crypto's optimized implementation. The difference is imperceptible for fixtures and typical chapter sizes.
- **Argon2id performance**: The custom implementation prioritizes correctness over performance (no SIMD optimization). With default parameters (m=64 MiB, t=3, p=4), a single derivation takes roughly tens to hundreds of milliseconds depending on the device.
- **X.509**: Only reads `subjectPublicKeyInfo` (Ed25519, OID `1.3.101.112`), `notBefore/notAfter`, and CN; does not perform CA chain/path validation (consistent with the reference implementation -- certificates are treated as self-signed, and trust policy is delegated to the application layer).
- **Chunked UCXE**: The decryption path is implemented (section 7.7), but testdata fixtures are all non-chunked small files, so the chunked path is not covered by fixtures (logic is implemented per specification).
- **SHA256/SHA512 manifest**: The reference implementation only produces BLAKE3; `verifyIntegrity()` selects the digest algorithm based on the `Hash-Algorithm` header, but this SDK currently only includes BLAKE3. Archives using SHA256/SHA512 will fail integrity verification rather than incorrectly passing (such archives are outside the reference implementation's output scope).

---

## Versioning

This SDK uses `X.Y.Z` versioning (see project ADR-012):
- **`X.Y`** (first two digits) = the supported **UCX standard version** (major.minor). **Same first two digits => supports the same UCX standard with identical public API**.
- **`Z`** (last digit) = the SDK's own patch number (bug fixes only, no public API changes).

Current version **0.4.0** corresponds to UCX standard **0.4.x**. When the UCX standard upgrades to the next minor version (e.g., 0.5), a new SDK line (0.5.x) will be created, while the old standard line (0.4.x) **continues to receive patches and is not deprecated** (similar to how Python maintains multiple version series in parallel).

> Note: SwiftPM's `Package.swift` does not carry a version field; versioning is managed via **git tags**.
> Current version **0.4.0**, published via `git tag v0.4.0`.

---

## License

MIT, see [`LICENSE`](LICENSE).
