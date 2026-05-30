// =============================================================================
// Aes.swift —— 纯 Swift AES-256 块密码 + CBC 解密。
//
// 为什么自带实现：swift-crypto / CryptoKit 仅暴露 AES.GCM，不提供原始 AES 块
// 或 AES-CBC 模式。UCXE 的 AES-256-CBC 算法（algo=0x02，Encrypt-then-MAC）需要
// 原始 CBC 解密，故此处内置标准 AES-256 解密 + CBC 链接（FIPS-197）。
//
// 仅实现解密路径（阅读器只需解密）。
// =============================================================================

import Foundation

enum Aes {
    // AES S-box / 逆 S-box。
    private static let sbox: [UInt8] = [
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
    ]

    private static let invSbox: [UInt8] = {
        var inv = [UInt8](repeating: 0, count: 256)
        for i in 0..<256 {
            inv[Int(sbox[i])] = UInt8(i)
        }
        return inv
    }()

    // 轮常量（足够 AES-256 的 14 轮 / 8 个 Rcon）。
    private static let rcon: [UInt8] = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36,0x6c,0xd8,0xab,0x4d]

    /// GF(2^8) 乘法。
    private static func gmul(_ a: UInt8, _ b: UInt8) -> UInt8 {
        var a = a, b = b
        var p: UInt8 = 0
        for _ in 0..<8 {
            if (b & 1) != 0 { p ^= a }
            let hi = (a & 0x80) != 0
            a = a << 1
            if hi { a ^= 0x1b }
            b >>= 1
        }
        return p
    }

    /// AES-256 密钥扩展，返回 60 个 32 位字（15 轮密钥 × 4 字）。
    private static func keyExpansion(_ key: [UInt8]) -> [[UInt8]] {
        let Nk = 8       // 256-bit key = 8 words
        let Nr = 14
        let totalWords = 4 * (Nr + 1)   // 60
        var w = [[UInt8]](repeating: [0, 0, 0, 0], count: totalWords)
        for i in 0..<Nk {
            w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]
        }
        for i in Nk..<totalWords {
            var temp = w[i - 1]
            if i % Nk == 0 {
                // RotWord + SubWord + Rcon。
                temp = [temp[1], temp[2], temp[3], temp[0]]
                temp = temp.map { sbox[Int($0)] }
                temp[0] ^= rcon[i / Nk - 1]
            } else if i % Nk == 4 {
                // AES-256 额外的 SubWord。
                temp = temp.map { sbox[Int($0)] }
            }
            w[i] = [
                w[i - Nk][0] ^ temp[0],
                w[i - Nk][1] ^ temp[1],
                w[i - Nk][2] ^ temp[2],
                w[i - Nk][3] ^ temp[3],
            ]
        }
        return w
    }

    /// 解密单个 16 字节块（state 列主序）。
    private static func decryptBlock(_ input: [UInt8], roundKeys w: [[UInt8]]) -> [UInt8] {
        let Nr = 14
        // state[r][c]：列主序填充。
        var state = [[UInt8]](repeating: [0, 0, 0, 0], count: 4)
        for i in 0..<16 {
            state[i % 4][i / 4] = input[i]
        }

        addRoundKey(&state, w, round: Nr)
        var round = Nr - 1
        while round >= 1 {
            invShiftRows(&state)
            invSubBytes(&state)
            addRoundKey(&state, w, round: round)
            invMixColumns(&state)
            round -= 1
        }
        invShiftRows(&state)
        invSubBytes(&state)
        addRoundKey(&state, w, round: 0)

        var out = [UInt8](repeating: 0, count: 16)
        for i in 0..<16 {
            out[i] = state[i % 4][i / 4]
        }
        return out
    }

    private static func addRoundKey(_ state: inout [[UInt8]], _ w: [[UInt8]], round: Int) {
        for c in 0..<4 {
            let word = w[round * 4 + c]
            for r in 0..<4 {
                state[r][c] ^= word[r]
            }
        }
    }

    private static func invSubBytes(_ state: inout [[UInt8]]) {
        for r in 0..<4 {
            for c in 0..<4 {
                state[r][c] = invSbox[Int(state[r][c])]
            }
        }
    }

    private static func invShiftRows(_ state: inout [[UInt8]]) {
        // 第 r 行右移 r。
        for r in 1..<4 {
            let row = state[r]
            for c in 0..<4 {
                state[r][c] = row[(c + 4 - r) % 4]
            }
        }
    }

    private static func invMixColumns(_ state: inout [[UInt8]]) {
        for c in 0..<4 {
            let a0 = state[0][c], a1 = state[1][c], a2 = state[2][c], a3 = state[3][c]
            state[0][c] = gmul(a0, 0x0e) ^ gmul(a1, 0x0b) ^ gmul(a2, 0x0d) ^ gmul(a3, 0x09)
            state[1][c] = gmul(a0, 0x09) ^ gmul(a1, 0x0e) ^ gmul(a2, 0x0b) ^ gmul(a3, 0x0d)
            state[2][c] = gmul(a0, 0x0d) ^ gmul(a1, 0x09) ^ gmul(a2, 0x0e) ^ gmul(a3, 0x0b)
            state[3][c] = gmul(a0, 0x0b) ^ gmul(a1, 0x0d) ^ gmul(a2, 0x09) ^ gmul(a3, 0x0e)
        }
    }

    /// AES-256-CBC 解密。ciphertext 必须是 16 的整数倍；返回带 PKCS#7 填充的明文。
    static func cbcDecrypt(ciphertext: [UInt8], key: [UInt8], iv: [UInt8]) throws -> [UInt8] {
        guard key.count == 32, iv.count == 16, ciphertext.count % 16 == 0, !ciphertext.isEmpty else {
            throw UcxError.decryptionError
        }
        let w = keyExpansion(key)
        var out = [UInt8]()
        out.reserveCapacity(ciphertext.count)
        var prev = iv
        var offset = 0
        while offset < ciphertext.count {
            let block = Array(ciphertext[offset..<offset + 16])
            let decrypted = decryptBlock(block, roundKeys: w)
            // CBC：明文块 = decrypt(密文块) XOR 前一密文块（或 IV）。
            var plainBlock = [UInt8](repeating: 0, count: 16)
            for i in 0..<16 {
                plainBlock[i] = decrypted[i] ^ prev[i]
            }
            out.append(contentsOf: plainBlock)
            prev = block
            offset += 16
        }
        return out
    }
}
