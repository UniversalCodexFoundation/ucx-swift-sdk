// swift-tools-version:5.9
// =============================================================================
// Package.swift —— Unicodex Swift SDK 的 SwiftPM 包清单。
//
// 该 SDK 是一个【只读阅读器】实现，提供：
//   - parse     解析 .ucx (ZIP) 归档：mimetype / MANIFEST / codex.json / struct.json
//   - integrity BLAKE3 完整性校验（对照 MANIFEST 的 Base64 摘要）
//   - verify    Ed25519 双层签名验证（Layer1 SF/EC + Layer2 UCX Signing Block）
//   - decrypt   UCXE 解密（直接密钥 & 口令模式）
//
// 设计取舍：
//   - 对称加密 / Ed25519 / HMAC / SHA256 使用 Apple 官方 *swift-crypto*（Crypto 模块），
//     它与 CryptoKit API 完全一致，但跨平台（Linux / Windows / Apple），便于在 CI 上构建。
//   - ZIP 读取使用 *ZIPFoundation*。
//   - X.509 / DER 解析使用 Apple *swift-asn1* + *swift-certificates*（X509 模块）。
//   - BLAKE3 使用纯 Swift 实现（见 Sources/Unicodex/Blake3.swift），不引入外部依赖，
//     避免某些平台缺少 BLAKE3 binding 而无法构建。
//   - Argon2id：经调研，Swift 生态缺少成熟、纯 Swift、可跨平台构建的 Argon2id 库
//     （swift-argon2 等多为 C 封装且不在 SwiftPM 注册表稳定可用）。本 SDK 内置了一份
//     纯 Swift 的 Argon2id 实现（见 Sources/Unicodex/Argon2.swift），用于满足口令解密。
//   - PBKDF2-HMAC-SHA256：基于 swift-crypto 的 HMAC 自实现（见 Sources/Unicodex/Pbkdf2.swift）。
// =============================================================================

import PackageDescription

let package = Package(
    name: "Unicodex",
    platforms: [
        // 这些平台版本足以覆盖 swift-crypto / swift-certificates 的需求。
        .macOS(.v13),
        .iOS(.v16),
    ],
    products: [
        // 对外暴露的库产品，module 名为 Unicodex（符合 SDK-API.md §2 的 Swift 映射）。
        .library(name: "Unicodex", targets: ["Unicodex"]),
    ],
    dependencies: [
        // ZIP 归档读取。
        .package(url: "https://github.com/weichsel/ZIPFoundation.git", from: "0.9.19"),
        // Apple 官方跨平台加密库（CryptoKit 等价 API）：AES.GCM / ChaChaPoly / Curve25519 / HMAC / SHA256。
        .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0"),
        // X.509 证书解析（读取 Ed25519 SPKI 公钥与有效期）。
        .package(url: "https://github.com/apple/swift-certificates.git", from: "1.0.0"),
        // ASN.1/DER 基础设施（swift-certificates 的底座，亦可单独使用）。
        .package(url: "https://github.com/apple/swift-asn1.git", from: "1.0.0"),
    ],
    targets: [
        .target(
            name: "Unicodex",
            dependencies: [
                .product(name: "ZIPFoundation", package: "ZIPFoundation"),
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "X509", package: "swift-certificates"),
                .product(name: "SwiftASN1", package: "swift-asn1"),
            ],
            path: "Sources/Unicodex"
        ),
        .testTarget(
            name: "UnicodexTests",
            dependencies: ["Unicodex"],
            path: "Tests/UnicodexTests",
            // 一致性测试需要读取打包进来的 testdata 夹具。
            // 注意：SwiftPM 要求资源位于 target 目录内，故夹具置于 Tests/UnicodexTests/testdata。
            // 该目录是 sdk/swift/testdata 的副本（顶层 testdata 保留以便独立开源/外部工具使用）。
            resources: [
                .copy("testdata")
            ]
        ),
    ]
)
