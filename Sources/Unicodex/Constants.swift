// =============================================================================
// Constants.swift —— SDK 暴露的量化常量（对齐 SDK-API.md §6 / UCX-FORMAT.md Appendix A）。
//
// 命名遵循 Swift 习惯：常量用 lowerCamelCase（SDK-API.md §2 中 Swift 常量列为 camelCase）。
// 所有数值均源自字节级规范 UCX-FORMAT.md，已逐一标注来源章节。
// =============================================================================

import Foundation

/// Unicodex 全局常量命名空间。
public enum UcxConstants {
    // -------------------------------------------------------------------------
    // 容器层常量
    // -------------------------------------------------------------------------

    /// mimetype 字符串（28 字节，无尾随换行）。UCX-FORMAT §2.1。
    public static let mimetype = "application/vnd.unicodex+zip"

    /// ZIP 本地文件头魔数，必须出现在文件 offset 0。UCX-FORMAT §1。
    public static let zipMagic: [UInt8] = [0x50, 0x4B, 0x03, 0x04]

    /// UCXE 加密容器魔数（"UCXE"）。UCX-FORMAT §7.1。
    public static let ucxeMagic: [UInt8] = [0x55, 0x43, 0x58, 0x45]

    /// UCXE 格式版本。UCX-FORMAT §7.1。
    public static let ucxeFormatVersion: UInt8 = 0x01

    /// 解析器接受的最大 UCX MAJOR 版本（>1 拒绝）。UCX-FORMAT §3.1。
    public static let supportedUcxMajor: Int = 1

    // -------------------------------------------------------------------------
    // 对称算法 ID（UCXE 头部第 6 字节，offset 5）。UCX-FORMAT §7.3。
    // -------------------------------------------------------------------------

    /// AES-256-GCM：nonce 12，tag 16。
    public static let algoAes256Gcm: UInt8 = 0x01
    /// AES-256-CBC + HMAC-SHA256（Encrypt-then-MAC）：iv 16，mac 32。
    public static let algoAes256Cbc: UInt8 = 0x02
    /// ChaCha20-Poly1305：nonce 12，tag 16。
    public static let algoChaCha20Poly1305: UInt8 = 0x03

    // -------------------------------------------------------------------------
    // KDF ID（UCXE 头部第 7 字节，offset 6）。UCX-FORMAT §7.4。
    // -------------------------------------------------------------------------

    /// None：直接密钥，无参数块。
    public static let kdfNone: UInt8 = 0x00
    /// Argon2id：参数块 12B（mem_kib:u32 ‖ time:u32 ‖ par:u32，LE）。
    public static let kdfArgon2id: UInt8 = 0x01
    /// PBKDF2-HMAC-SHA256：参数块 4B（iterations:u32，LE）。
    public static let kdfPbkdf2HmacSha256: UInt8 = 0x02

    // -------------------------------------------------------------------------
    // 长度常量。UCX-FORMAT Appendix A。
    // -------------------------------------------------------------------------

    /// AEAD nonce 长度（GCM / ChaCha20）。
    public static let aeadNonceLen = 12
    /// AES-CBC IV 长度。
    public static let cbcIvLen = 16
    /// GCM 认证标签长度。
    public static let gcmTagLen = 16
    /// ChaCha20-Poly1305 认证标签长度。
    public static let chachaTagLen = 16
    /// AES-CBC 的 HMAC-SHA256 标签长度。
    public static let cbcMacLen = 32
    /// 口令解密路径要求的 salt 长度（恰好 16）。UCX-FORMAT §7.8。
    public static let saltLen = 16

    // -------------------------------------------------------------------------
    // KDF 默认值与边界。UCX-FORMAT §8。
    // -------------------------------------------------------------------------

    /// Argon2 版本 0x13（v19）。
    public static let argon2Version: UInt8 = 0x13
    /// Argon2id 默认内存（KiB，= 64 MiB）；边界 19456..4194304。
    public static let argon2DefaultMemKib: UInt32 = 65536
    /// Argon2id 默认 time_cost；边界 2..100。
    public static let argon2DefaultTime: UInt32 = 3
    /// Argon2id 默认 parallelism；≥1。
    public static let argon2DefaultParallelism: UInt32 = 4
    /// PBKDF2 默认迭代次数；边界 100000..10000000。
    public static let pbkdf2DefaultIters: UInt32 = 600000

    // Argon2 参数边界（解析时拒绝越界）。UCX-FORMAT §8.1。
    public static let argon2MinMemKib: UInt32 = 19456
    public static let argon2MaxMemKib: UInt32 = 4194304
    public static let argon2MinTime: UInt32 = 2
    public static let argon2MaxTime: UInt32 = 100
    public static let argon2MinParallelism: UInt32 = 1

    // PBKDF2 参数边界。UCX-FORMAT §8.2。
    public static let pbkdf2MinIters: UInt32 = 100000
    public static let pbkdf2MaxIters: UInt32 = 10000000

    // -------------------------------------------------------------------------
    // 分块（大文件）。UCX-FORMAT §7.7。
    // -------------------------------------------------------------------------

    /// 分块阈值：明文 > 64 MiB 才分块（严格 >）。
    public static let chunkThreshold: UInt64 = 67108864
    /// 单块大小：1 MiB。
    public static let chunkSize = 1048576

    // -------------------------------------------------------------------------
    // 签名。UCX-FORMAT §6。
    // -------------------------------------------------------------------------

    /// Layer1/Layer2 算法 ID：Ed25519+BLAKE3。
    public static let sigAlgoEd25519Blake3: UInt32 = 0x0001
    /// Ed25519 签名长度。
    public static let ed25519SigLen = 64
    /// Ed25519 公钥长度。
    public static let ed25519PubkeyLen = 32
    /// Ed25519 在 X.509 SPKI 中的 OID。
    public static let ed25519SpkiOid = "1.3.101.112"
    /// Layer2 签名块魔数（16 字节，注意尾随 NUL）。
    public static let l2BlockMagic: [UInt8] = Array("UCX Sig Block 1\0".utf8)
    /// Layer2 pair id。
    public static let l2PairId: UInt32 = 0x55435801
    /// Layer2 分块摘要前缀字节。
    public static let l2ChunkPrefix: UInt8 = 0xA5
    /// Layer2 顶层摘要前缀字节。
    public static let l2TopPrefix: UInt8 = 0x5A
    /// Layer2 protected 数据的分块大小（1 MiB）。UCX-FORMAT §6.2.2。
    public static let l2ChunkSize = 1048576
}
