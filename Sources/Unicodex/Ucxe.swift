// =============================================================================
// Ucxe.swift —— UCXE 加密容器解析 + 解密（对齐 UCX-FORMAT §7）。
//
// 头部字段序（整数 LE）：
//   magic(4) | ver(1) | algo(1) | kdf(1) | flags(1)
//   | KDF参数(0/4/12) | saltLen(u16) | salt | ivLen(u16) | iv
//   | ctLen(u64) | ciphertext | tag
//
// AAD 构造（关键）：
//   AEAD: header(8) ‖ kdf_params ‖ salt（用磁盘上的**原始 flags 字节**，含 reserved bits）
//   CBC : HMAC 覆盖 header(8) ‖ iv ‖ ciphertext（仅 8 字节 header，不含 kdf/salt）
//
// 解密失败统一折叠为不透明 UcxError.decryptionError（防 oracle）。
// =============================================================================

import Foundation
import Crypto

/// 解析后的 UCXE 头部 + 载荷。
struct UcxeContainer {
    let rawHeader8: [UInt8]      // header 的前 8 字节（含原始 flags，用于 AAD/HMAC）
    let version: UInt8
    let algo: UInt8
    let kdf: UInt8
    let flags: UInt8
    let chunked: Bool            // flags bit0
    let kdfParams: [UInt8]       // 0/4/12 字节原始 LE 编码
    let argon2: Argon2Params?    // 解析后的 Argon2 参数（kdf=Argon2id 时）
    let pbkdf2Iters: UInt32?     // 解析后的 PBKDF2 迭代数（kdf=PBKDF2 时）
    let salt: [UInt8]
    let iv: [UInt8]
    let ciphertext: [UInt8]
    let tag: [UInt8]
}

struct Argon2Params {
    let memoryKib: UInt32
    let timeCost: UInt32
    let parallelism: UInt32
}

enum Ucxe {
    /// 前 4 字节是否等于 UCXE magic。
    static func isUcxe(_ data: [UInt8]) -> Bool {
        return data.count >= 4 && Array(data[0..<4]) == UcxConstants.ucxeMagic
    }

    // -------------------------------------------------------------------------
    // 头部解析
    // -------------------------------------------------------------------------

    /// 解析 UCXE 字节为容器结构。任何越界/非法 → 抛错（解析阶段允许具体错误；
    /// 公开解密 API 会把它折叠为 decryptionError）。
    static func parse(_ data: [UInt8]) throws -> UcxeContainer {
        var cursor = 0
        func need(_ n: Int) throws {
            guard cursor + n <= data.count else {
                throw UcxError.invalidFormat("UCXE: truncated at \(cursor), need \(n)")
            }
        }
        func readU16LE() throws -> Int {
            try need(2)
            let v = Int(data[cursor]) | (Int(data[cursor + 1]) << 8)
            cursor += 2
            return v
        }
        func readU32LE() throws -> UInt32 {
            try need(4)
            let v = UInt32(data[cursor])
                | (UInt32(data[cursor + 1]) << 8)
                | (UInt32(data[cursor + 2]) << 16)
                | (UInt32(data[cursor + 3]) << 24)
            cursor += 4
            return v
        }
        func readU64LE() throws -> UInt64 {
            try need(8)
            var v: UInt64 = 0
            for i in 0..<8 {
                v |= UInt64(data[cursor + i]) << (8 * i)
            }
            cursor += 8
            return v
        }

        // magic(4)
        try need(4)
        guard Array(data[0..<4]) == UcxConstants.ucxeMagic else {
            throw UcxError.invalidFormat("UCXE: bad magic")
        }
        cursor = 4

        // version(1)
        try need(1); let version = data[cursor]; cursor += 1
        guard version == UcxConstants.ucxeFormatVersion else {
            throw UcxError.invalidFormat("UCXE: unsupported version \(version)")
        }
        // algo(1)
        try need(1); let algo = data[cursor]; cursor += 1
        guard algo == UcxConstants.algoAes256Gcm
            || algo == UcxConstants.algoAes256Cbc
            || algo == UcxConstants.algoChaCha20Poly1305 else {
            throw UcxError.invalidFormat("UCXE: unknown algo \(algo)")
        }
        // kdf(1)
        try need(1); let kdf = data[cursor]; cursor += 1
        guard kdf == UcxConstants.kdfNone
            || kdf == UcxConstants.kdfArgon2id
            || kdf == UcxConstants.kdfPbkdf2HmacSha256 else {
            throw UcxError.invalidFormat("UCXE: unknown kdf \(kdf)")
        }
        // flags(1) —— 保留原始字节用于 AAD。
        try need(1); let flags = data[cursor]; cursor += 1
        let chunked = (flags & 0x01) != 0

        // header8 = data[0..8]。
        let rawHeader8 = Array(data[0..<8])

        // KDF 参数块。
        var kdfParams: [UInt8] = []
        var argon2: Argon2Params? = nil
        var pbkdf2Iters: UInt32? = nil
        switch kdf {
        case UcxConstants.kdfNone:
            break
        case UcxConstants.kdfArgon2id:
            let start = cursor
            let mem = try readU32LE()
            let time = try readU32LE()
            let par = try readU32LE()
            kdfParams = Array(data[start..<cursor])
            // 参数边界校验（UCX-FORMAT §8.1）。
            // [SECURITY] ARGON2-BOUND：parallelism 不得超过 255（参考 Argon2 C 库 uint8 上限）。
            guard mem >= UcxConstants.argon2MinMemKib, mem <= UcxConstants.argon2MaxMemKib,
                  time >= UcxConstants.argon2MinTime, time <= UcxConstants.argon2MaxTime,
                  par >= UcxConstants.argon2MinParallelism, par <= 255 else {
                throw UcxError.invalidFormat("UCXE: argon2 params out of range")
            }
            argon2 = Argon2Params(memoryKib: mem, timeCost: time, parallelism: par)
        case UcxConstants.kdfPbkdf2HmacSha256:
            let start = cursor
            let iters = try readU32LE()
            kdfParams = Array(data[start..<cursor])
            guard iters >= UcxConstants.pbkdf2MinIters, iters <= UcxConstants.pbkdf2MaxIters else {
                throw UcxError.invalidFormat("UCXE: pbkdf2 iters out of range")
            }
            pbkdf2Iters = iters
        default:
            throw UcxError.invalidFormat("UCXE: unreachable kdf")
        }

        // saltLen(u16) ‖ salt。
        let saltLen = try readU16LE()
        guard saltLen <= 1024 else { throw UcxError.invalidFormat("UCXE: salt too long") }
        try need(saltLen)
        let salt = Array(data[cursor..<cursor + saltLen]); cursor += saltLen

        // ivLen(u16) ‖ iv。
        let ivLen = try readU16LE()
        guard ivLen <= 256 else { throw UcxError.invalidFormat("UCXE: iv too long") }
        try need(ivLen)
        let iv = Array(data[cursor..<cursor + ivLen]); cursor += ivLen

        // ctLen(u64) ‖ ciphertext。
        let ctLen64 = try readU64LE()
        guard ctLen64 <= 16 * 1024 * 1024 * 1024 else {
            throw UcxError.invalidFormat("UCXE: ciphertext too large")
        }
        let ctLen = Int(ctLen64)
        try need(ctLen)
        let ciphertext = Array(data[cursor..<cursor + ctLen]); cursor += ctLen

        // tag（长度由算法决定，无长度前缀）。
        let tagLen: Int
        switch algo {
        case UcxConstants.algoAes256Gcm: tagLen = UcxConstants.gcmTagLen
        case UcxConstants.algoAes256Cbc: tagLen = UcxConstants.cbcMacLen
        case UcxConstants.algoChaCha20Poly1305: tagLen = UcxConstants.chachaTagLen
        default: throw UcxError.invalidFormat("UCXE: unreachable algo")
        }
        try need(tagLen)
        let tag = Array(data[cursor..<cursor + tagLen]); cursor += tagLen

        return UcxeContainer(
            rawHeader8: rawHeader8,
            version: version,
            algo: algo,
            kdf: kdf,
            flags: flags,
            chunked: chunked,
            kdfParams: kdfParams,
            argon2: argon2,
            pbkdf2Iters: pbkdf2Iters,
            salt: salt,
            iv: iv,
            ciphertext: ciphertext,
            tag: tag
        )
    }

    // -------------------------------------------------------------------------
    // AAD 构造
    // -------------------------------------------------------------------------

    /// AEAD 的 AAD = header(8) ‖ kdf_params ‖ salt（UCX-FORMAT §7.6）。
    static func aeadAad(_ c: UcxeContainer) -> [UInt8] {
        var aad = c.rawHeader8
        aad.append(contentsOf: c.kdfParams)
        aad.append(contentsOf: c.salt)
        return aad
    }

    // -------------------------------------------------------------------------
    // 解密入口（直接密钥 / 口令）
    // -------------------------------------------------------------------------

    /// 直接密钥模式（KDF=None）。AES-CBC 在此模式被拒（需 64 字节 enc+mac）。
    static func decryptWithKey(_ data: [UInt8], key: [UInt8]) throws -> [UInt8] {
        do {
            let c = try parse(data)
            guard c.kdf == UcxConstants.kdfNone else {
                // 直接密钥要求 KDF=None。
                throw UcxError.decryptionError
            }
            guard key.count == 32 else { throw UcxError.decryptionError }
            if c.algo == UcxConstants.algoAes256Cbc {
                // 直接密钥模式拒绝 CBC。
                throw UcxError.decryptionError
            }
            return try decryptAEAD(c, key: key)
        } catch let e as UcxError {
            // 折叠所有非 IO 错误为 decryptionError。
            if case .ioError = e { throw e }
            throw UcxError.decryptionError
        } catch {
            throw UcxError.decryptionError
        }
    }

    /// 口令模式（KDF≠None）：NFC 归一化 → KDF → AEAD/CBC。
    ///
    /// [P1 key-zeroing] 解密完成后对派生密钥和口令字节进行 best-effort 清零，
    /// 减少密钥材料在内存中的残留时间。使用 withUnsafeMutableBufferPointer
    /// 绕过 Swift 优化器可能的死存储消除。
    static func decryptWithPassphrase(_ data: [UInt8], passphrase: String) throws -> [UInt8] {
        do {
            let c = try parse(data)
            guard c.kdf != UcxConstants.kdfNone else { throw UcxError.decryptionError }
            // salt 必须恰好 16 字节（UCX-FORMAT §7.8）。
            guard c.salt.count == UcxConstants.saltLen else { throw UcxError.decryptionError }
            // [SECURITY] UCX-FORMAT 7.7：CBC 模式永远不使用分块，拒绝非法组合。
            if c.chunked && c.algo == UcxConstants.algoAes256Cbc {
                throw UcxError.decryptionError
            }

            // 口令做 NFC 归一化后取 UTF-8 字节。
            let normalized = passphrase.precomposedStringWithCanonicalMapping  // NFC
            var pwBytes = Array(normalized.utf8)
            guard !pwBytes.isEmpty else { throw UcxError.decryptionError }

            // 输出长度：AEAD 32，CBC 64。
            let isCbc = (c.algo == UcxConstants.algoAes256Cbc)
            let dkLen = isCbc ? 64 : 32

            var derived: [UInt8]
            switch c.kdf {
            case UcxConstants.kdfArgon2id:
                guard let p = c.argon2 else { throw UcxError.decryptionError }
                derived = Argon2.derive(
                    password: pwBytes,
                    salt: c.salt,
                    memoryKib: p.memoryKib,
                    iterations: p.timeCost,
                    parallelism: p.parallelism,
                    tagLength: dkLen
                )
            case UcxConstants.kdfPbkdf2HmacSha256:
                guard let iters = c.pbkdf2Iters else { throw UcxError.decryptionError }
                derived = Pbkdf2.derive(
                    password: pwBytes,
                    salt: c.salt,
                    iterations: Int(iters),
                    dkLen: dkLen
                )
            default:
                throw UcxError.decryptionError
            }

            // 先清零口令字节（不再需要）。
            zeroBytes(&pwBytes)

            let result: [UInt8]
            if isCbc {
                // enc_key = derived[0..32]，mac_key = derived[32..64]。
                var encKey = Array(derived[0..<32])
                var macKey = Array(derived[32..<64])
                result = try decryptCBC(c, encKey: encKey, macKey: macKey)
                // 清零 CBC 子密钥。
                zeroBytes(&encKey)
                zeroBytes(&macKey)
            } else {
                // [SECURITY] AEAD 密钥副本使用后清零，减少密钥材料内存残留。
                var aeadKey = Array(derived[0..<32])
                defer { zeroBytes(&aeadKey) }
                result = try decryptAEAD(c, key: aeadKey)
            }

            // 清零派生密钥。
            zeroBytes(&derived)
            return result
        } catch let e as UcxError {
            if case .ioError = e { throw e }
            throw UcxError.decryptionError
        } catch {
            throw UcxError.decryptionError
        }
    }

    // -------------------------------------------------------------------------
    // AEAD 解密（GCM / ChaCha20-Poly1305），含分块支持
    // -------------------------------------------------------------------------

    private static func decryptAEAD(_ c: UcxeContainer, key: [UInt8]) throws -> [UInt8] {
        // [SECURITY] UCX-FORMAT 7.7：CBC 模式永远不使用分块，拒绝非法组合。
        if c.chunked && c.algo == UcxConstants.algoAes256Cbc {
            throw UcxError.decryptionError
        }
        let aad = aeadAad(c)
        if c.chunked {
            return try decryptChunked(c, key: key, aad: aad)
        }
        // 非分块：require 12-byte nonce + 16-byte tag。
        guard c.iv.count == UcxConstants.aeadNonceLen else { throw UcxError.decryptionError }
        guard c.tag.count == 16 else { throw UcxError.decryptionError }
        return try aeadOpen(algo: c.algo, key: key, nonce: c.iv, ciphertext: c.ciphertext, tag: c.tag, aad: aad)
    }

    /// 单块 AEAD open。
    private static func aeadOpen(algo: UInt8, key: [UInt8], nonce: [UInt8], ciphertext: [UInt8], tag: [UInt8], aad: [UInt8]) throws -> [UInt8] {
        let symKey = SymmetricKey(data: key)
        do {
            switch algo {
            case UcxConstants.algoAes256Gcm:
                let sealed = try AES.GCM.SealedBox(
                    nonce: try AES.GCM.Nonce(data: nonce),
                    ciphertext: ciphertext,
                    tag: tag
                )
                let pt = try AES.GCM.open(sealed, using: symKey, authenticating: aad)
                return [UInt8](pt)
            case UcxConstants.algoChaCha20Poly1305:
                let sealed = try ChaChaPoly.SealedBox(
                    nonce: try ChaChaPoly.Nonce(data: nonce),
                    ciphertext: ciphertext,
                    tag: tag
                )
                let pt = try ChaChaPoly.open(sealed, using: symKey, authenticating: aad)
                return [UInt8](pt)
            default:
                throw UcxError.decryptionError
            }
        } catch {
            throw UcxError.decryptionError
        }
    }

    /// 分块 AEAD 解密（UCX-FORMAT §7.7）。
    ///
    /// 关键安全措施：chunk_aad = file_aad || u32_le(chunk_count)。
    /// 将总分块数绑定到 AAD 中，防止攻击者通过删除末尾分块并篡改 chunk_count
    /// 来截断密文而不被检测到（anti-truncation）。
    /// 参考 Rust 实现：ucx-crypto/src/chunked.rs:135-140 build_chunk_aad()。
    private static func decryptChunked(_ c: UcxeContainer, key: [UInt8], aad: [UInt8]) throws -> [UInt8] {
        // 头部 IV 字段是 12 字节 base nonce。
        guard c.iv.count == 12 else { throw UcxError.decryptionError }
        let baseNonce = c.iv
        let stream = c.ciphertext
        var cursor = 0
        func readU32LE() throws -> Int {
            guard cursor + 4 <= stream.count else { throw UcxError.decryptionError }
            let v = Int(stream[cursor])
                | (Int(stream[cursor + 1]) << 8)
                | (Int(stream[cursor + 2]) << 16)
                | (Int(stream[cursor + 3]) << 24)
            cursor += 4
            return v
        }

        let chunkCount = try readU32LE()
        // [SECURITY] CHUNK-COUNT-BOUND：限制最大分块数，防止 DoS。
        // 合理上限：剩余数据 / 16（每个 chunk 至少有 16 字节 tag）或硬上限 16777216。
        let maxChunks = min((stream.count - cursor) / 16, 16777216)
        guard chunkCount >= 0, chunkCount <= maxChunks else { throw UcxError.decryptionError }

        // [P0 anti-truncation] 构造 chunk_aad = file_aad || u32_le(chunk_count)。
        // 将 chunk_count 的 4 字节小端表示追加到 file-level AAD，
        // 使得每个分块的 AEAD 认证都绑定了总分块数。
        let chunkCountU32 = UInt32(chunkCount)
        var chunkAad = aad
        chunkAad.append(UInt8(chunkCountU32 & 0xff))
        chunkAad.append(UInt8((chunkCountU32 >> 8) & 0xff))
        chunkAad.append(UInt8((chunkCountU32 >> 16) & 0xff))
        chunkAad.append(UInt8((chunkCountU32 >> 24) & 0xff))

        var plaintext = [UInt8]()
        for i in 0..<chunkCount {
            let ctSize = try readU32LE()
            guard cursor + ctSize + 16 <= stream.count else { throw UcxError.decryptionError }
            let ct = Array(stream[cursor..<cursor + ctSize]); cursor += ctSize
            let tag = Array(stream[cursor..<cursor + 16]); cursor += 16

            // 子 nonce = base[0..8] ‖ u32_be(i)。
            var nonce = Array(baseNonce[0..<8])
            let idx = UInt32(i)
            nonce.append(UInt8((idx >> 24) & 0xff))
            nonce.append(UInt8((idx >> 16) & 0xff))
            nonce.append(UInt8((idx >> 8) & 0xff))
            nonce.append(UInt8(idx & 0xff))

            // 使用 chunkAad（含 chunk_count）而非原始 aad。
            let pt = try aeadOpen(algo: c.algo, key: key, nonce: nonce, ciphertext: ct, tag: tag, aad: chunkAad)
            plaintext.append(contentsOf: pt)
        }
        return plaintext
    }

    // -------------------------------------------------------------------------
    // AES-256-CBC + HMAC-SHA256（Encrypt-then-MAC）
    // -------------------------------------------------------------------------

    /// 先验证 HMAC（覆盖 header(8) ‖ iv ‖ ciphertext，常量时间），再 AES-CBC 解密 + PKCS#7 去填充。
    private static func decryptCBC(_ c: UcxeContainer, encKey: [UInt8], macKey: [UInt8]) throws -> [UInt8] {
        guard c.iv.count == UcxConstants.cbcIvLen else { throw UcxError.decryptionError }
        guard c.tag.count == UcxConstants.cbcMacLen else { throw UcxError.decryptionError }

        // HMAC over header(8) ‖ iv ‖ ciphertext。
        var macInput = c.rawHeader8
        macInput.append(contentsOf: c.iv)
        macInput.append(contentsOf: c.ciphertext)
        let computed = Array(HMAC<SHA256>.authenticationCode(for: macInput, using: SymmetricKey(data: macKey)))
        // 常量时间比较。
        guard constantTimeEquals(computed, c.tag) else { throw UcxError.decryptionError }

        // AES-256-CBC 解密。
        let decrypted = try Aes.cbcDecrypt(ciphertext: c.ciphertext, key: encKey, iv: c.iv)
        // PKCS#7 去填充。
        return try pkcs7Unpad(decrypted)
    }

    /// 常量时间字节比较。
    ///
    /// [P1 constant-time] 当长度不同时，仍然遍历较短数组的长度进行 XOR，
    /// 避免通过执行时间差异泄露长度信息。最后将长度不匹配标记为不等。
    /// 虽然在当前协议中标签长度由算法固定（攻击者无法控制），
    /// 但函数签名承诺常量时间语义，实现应兑现承诺。
    private static func constantTimeEquals(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        let minLen = min(a.count, b.count)
        var diff: UInt8 = 0
        // 遍历较短长度，对每个字节做 XOR 累积。
        for i in 0..<minLen {
            diff |= a[i] ^ b[i]
        }
        // 长度不同 -> 设置 diff 非零。
        if a.count != b.count {
            diff |= 1
        }
        return diff == 0
    }

    /// PKCS#7 去填充（常量时间验证）。
    ///
    /// [P2 constant-time-unpad] 使用常量时间逻辑验证 padding 字节，
    /// 不在循环中提前返回。虽然 HMAC 验证在 CBC 解密前已以常量时间完成
    ///（攻击者无法触达 padding 校验），但作为纵深防御仍改为常量时间。
    private static func pkcs7Unpad(_ data: [UInt8]) throws -> [UInt8] {
        guard !data.isEmpty else { throw UcxError.decryptionError }
        let pad = data[data.count - 1]
        // pad 值必须在 1..16 范围内且不超过数据长度。
        guard pad >= 1, pad <= 16, Int(pad) <= data.count else {
            throw UcxError.decryptionError
        }
        let padLen = Int(pad)
        // 常量时间校验所有填充字节是否等于 pad。
        var diff: UInt8 = 0
        for i in (data.count - padLen)..<data.count {
            diff |= data[i] ^ pad
        }
        guard diff == 0 else { throw UcxError.decryptionError }
        return Array(data[0..<(data.count - padLen)])
    }

    /// Best-effort 内存清零，使用 withUnsafeMutableBufferPointer 绕过优化器的
    /// 死存储消除（dead store elimination），减少密钥材料在内存中的残留时间。
    private static func zeroBytes(_ bytes: inout [UInt8]) {
        bytes.withUnsafeMutableBufferPointer { ptr in
            for i in 0..<ptr.count {
                ptr[i] = 0
            }
        }
    }
}
