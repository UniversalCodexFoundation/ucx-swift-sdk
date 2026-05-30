// =============================================================================
// Pbkdf2.swift —— PBKDF2-HMAC-SHA256 实现（UCX-FORMAT §8.2）。
//
// 基于 swift-crypto 的 HMAC<SHA256>，按 RFC 2898 / RFC 8018 标准实现。
// 输出长度 dkLen 由调用方给出：AEAD 用 32 字节；AES-CBC 用 64 字节。
// =============================================================================

import Foundation
import Crypto

enum Pbkdf2 {
    /// PBKDF2-HMAC-SHA256 派生密钥。
    /// - Parameters:
    ///   - password: 口令（已 NFC 归一化后的 UTF-8 字节）。
    ///   - salt: 盐（本格式恒 16 字节）。
    ///   - iterations: 迭代次数。
    ///   - dkLen: 期望输出字节数（32 或 64）。
    static func derive(password: [UInt8], salt: [UInt8], iterations: Int, dkLen: Int) -> [UInt8] {
        let key = SymmetricKey(data: password)
        let hLen = SHA256.byteCount        // 32
        let blockCount = (dkLen + hLen - 1) / hLen
        var derived = [UInt8]()
        derived.reserveCapacity(blockCount * hLen)

        for blockIndex in 1...max(1, blockCount) {
            // U1 = HMAC(password, salt ‖ INT_32_BE(blockIndex))
            var saltBlock = salt
            saltBlock.append(UInt8((blockIndex >> 24) & 0xff))
            saltBlock.append(UInt8((blockIndex >> 16) & 0xff))
            saltBlock.append(UInt8((blockIndex >> 8) & 0xff))
            saltBlock.append(UInt8(blockIndex & 0xff))

            var u = Array(HMAC<SHA256>.authenticationCode(for: saltBlock, using: key))
            var t = u   // T = U1

            // Ui = HMAC(password, U_{i-1})；T ^= Ui。
            if iterations > 1 {
                for _ in 2...iterations {
                    u = Array(HMAC<SHA256>.authenticationCode(for: u, using: key))
                    for j in 0..<hLen {
                        t[j] ^= u[j]
                    }
                }
            }
            derived.append(contentsOf: t)
        }
        return Array(derived.prefix(dkLen))
    }
}
