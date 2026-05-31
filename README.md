<!--
  Unicodex Swift SDK README
  语言：简体中文（技术名词保留英文）
-->

[English](README_en.md) | 中文

# Unicodex Swift SDK

`.ucx` 小说容器的 **只读阅读器** Swift 实现：解析（parse）+ 完整性校验（integrity）+ Ed25519 双层签名验证（verify）+ UCXE 解密（decrypt）。

本 SDK 严格遵循字节级规范 [`UCX-FORMAT.md`](../UCX-FORMAT.md) 与跨语言统一契约 [`SDK-API.md`](../SDK-API.md)，并通过 `testdata/expected.json` 的一致性测试（T1–T10）。

不实现写入 / 签名 / 加密。

---

## 安装（SwiftPM）

在你的 `Package.swift` 中加入依赖：

```swift
dependencies: [
    .package(path: "../sdk/swift")   // 或指向独立发布的仓库 URL
],
targets: [
    .target(name: "YourApp", dependencies: [
        .product(name: "Unicodex", package: "Unicodex")
    ])
]
```

构建：

```bash
swift build
swift test    # 运行 T1–T10 一致性测试
```

> 注意：本 SDK 依赖 [swift-crypto](https://github.com/apple/swift-crypto)、[swift-certificates](https://github.com/apple/swift-certificates)、[swift-asn1](https://github.com/apple/swift-asn1)、[ZIPFoundation](https://github.com/weichsel/ZIPFoundation)。这些均为跨平台（macOS / Linux / Windows）SwiftPM 包。

---

## 快速上手

```swift
import Unicodex

// 1) 打开归档（路径或内存字节）
let archive = try UcxArchive.open("/path/to/book.ucx")
// 或：let archive = try UcxArchive.openBytes(dataBytes)

// 2) 元数据与目录
print(archive.codex.title.main)          // "Sample Novel"
print(archive.codex.ucxId)               // "urn:ucx:..."
for ch in archive.chapters() {
    print(ch.title, ch.file, ch.path)    // "第一章" "chapter-001.md" "content/chapter-001.md"
}

// 3) 读取章节
let text = try archive.readChapterText("chapter-001.md")

// 4) 完整性校验（BLAKE3 vs MANIFEST，Base64 比对）
let integrity = try archive.verifyIntegrity()
print(integrity.valid)                   // true

// 5) 签名验证（Ed25519 Layer1 + Layer2）
let sig = archive.verifySignatures()
print(sig.status)                        // .verified / .unsigned / .validWithWarnings / .invalid

// 6) 解密 UCXE（模块级函数）
let key = Array("0123456789abcdef0123456789abcdef".utf8)   // 32 字节
let ucxeBytes = try archive.readChapter("encrypted.md")
if Unicodex.isUcxe(ucxeBytes) {
    let plaintext = try Unicodex.decryptWithKey(ucxeBytes, key: key)
    // 或口令模式：
    // let pt = try Unicodex.decryptWithPassphrase(ucxeBytes, passphrase: "...")
}
```

---

## 能力矩阵（capabilities）

`Unicodex.capabilities()` 返回：

| 能力 | 值 | 说明 |
|------|----|------|
| `parse` | ✅ true | ZIP + JSON 解析 |
| `integrity` | ✅ true | 内置纯 Swift BLAKE3 |
| `verifySignatures` | ✅ true | Ed25519（swift-crypto）+ X.509（swift-certificates）双层验签 |
| `decryptDirectKey` | ✅ true | AES-256-GCM / ChaCha20-Poly1305（直接密钥） |
| `decryptPassphrase` | ✅ true | Argon2id / PBKDF2-HMAC-SHA256 + AEAD/CBC |
| `algorithms` | `["AES-256-GCM","AES-256-CBC","ChaCha20-Poly1305"]` | |
| `kdfs` | `["argon2id","pbkdf2"]` | |

本 SDK 达到契约 **Level 3（全功能）**。

### 算法/库映射

| 功能 | 实现 |
|------|------|
| ZIP 读取 | 自实现低层 ZIP 解析器 `ZipReader`（含 raw DEFLATE inflate `Inflate`），保证 Layer2 字节级访问 |
| BLAKE3 | 自实现纯 Swift `Blake3`（已对官方测试向量验证） |
| AES-256-GCM / ChaCha20-Poly1305 | swift-crypto `AES.GCM` / `ChaChaPoly` |
| AES-256-CBC | 自实现纯 Swift AES-256 解密 `Aes` + HMAC-SHA256（swift-crypto）Encrypt-then-MAC |
| Ed25519 | swift-crypto `Curve25519.Signing` |
| X.509 / DER | swift-certificates `X509` + swift-asn1 |
| Argon2id | 自实现纯 Swift `Argon2`（基于自实现 `Blake2b`，RFC 9106；已对参考实现验证 key 一致） |
| PBKDF2-HMAC-SHA256 | 自实现 `Pbkdf2`（基于 swift-crypto HMAC） |
| Base64 / Hex / PEM | Foundation + 自实现 `Encoding` |
| Unicode NFC | Foundation `precomposedStringWithCanonicalMapping` |

---

## 一致性测试（T1–T10）

`Tests/UnicodexTests/ConformanceTests.swift` 实现了契约 §8 全部 T1–T10，断言取自 `testdata/expected.json`：

- T1 codex 字段、T2 chapters、T3 章节正文、T4 BLAKE3 完整性（Base64）
- T5 已签名归档 → `VERIFIED`（含 signerId/subjectCn/fingerprint）、T6 未签名 → `UNSIGNED`
- T7 AES-GCM 直接密钥、T8 ChaCha20 直接密钥、T9 Argon2id 口令、T10 篡改 → `DecryptionError`

另含 BLAKE3 测试向量自检与 `capabilities()` 检查。

运行：`swift test`。

---

## Limitations（已知限制）

- **平台**：需要可用的 Swift 工具链（macOS / Linux / 带 Swift 的 Windows）。Apple 平台与 Linux 上 swift-crypto/swift-certificates 支持完善；纯 Windows 上 Swift 生态相对新，构建前请确认上述依赖在目标平台可解析。
- **AES-256-CBC 性能**：CBC 路径使用自实现的纯 Swift AES（未做表驱动/硬件加速优化），对大文件解密较慢；AEAD（GCM/ChaCha20）走 swift-crypto 的优化实现。夹具与常规章节体量无感。
- **Argon2id 性能**：自实现以正确性为先（非 SIMD 优化）。默认参数（m=64 MiB,t=3,p=4）下单次派生约数十毫秒到数百毫秒，取决于设备。
- **X.509**：仅读取 `subjectPublicKeyInfo`（Ed25519，OID `1.3.101.112`）与 `notBefore/notAfter`、CN；不做 CA 链/路径校验（与参考实现一致，证书按自签名处理，信任策略交由应用层）。
- **分块（chunked）UCXE**：已实现解密路径（§7.7），但 testdata 夹具均为非分块小文件，分块路径未由夹具覆盖（逻辑按规范实现）。
- **SHA256/SHA512 manifest**：参考实现只产出 BLAKE3；`verifyIntegrity()` 按 `Hash-Algorithm` 头选择摘要算法，但本 SDK 当前仅内置 BLAKE3，遇到 SHA256/SHA512 的归档其完整性校验会失败而非误报通过（这类归档不在参考实现产出范围内）。

---

## 版本号说明 (Versioning)

本 SDK 采用 `X.Y.Z` 版本号（见项目 ADR-012）：
- **`X.Y`**（前两位）= 所支持的 **UCX 标准版本**（major.minor）。**前两位相同 ⇒ 支持同一 UCX 标准、对外 API 相同**。
- **`Z`**（末位）= 本 SDK 自身的补丁号（修 bug、不改对外 API）。

当前版本 **0.4.0** 对应 UCX 标准 **0.4.x**。当 UCX 标准升级到下一个 minor（如 0.5）时会有新的 SDK 线（0.5.x），
而旧标准线（0.4.x）**持续发布补丁、不被废弃**（类似 Python 对多个版本系列并行维护）。

> 说明：SwiftPM 的 `Package.swift` 不携带 version 字段，版本由 **git tag** 标注。
> 当前版本 **0.4.0**，通过 `git tag v0.4.0` 发布。

---

## 许可

MIT OR Apache-2.0，详见 [`LICENSE`](LICENSE)。
