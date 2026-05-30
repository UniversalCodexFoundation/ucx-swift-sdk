// =============================================================================
// Blake2b.swift —— 纯 Swift BLAKE2b 实现（RFC 7693），供 Argon2id 内部使用。
//
// Argon2 的 H 与 H' 函数基于 BLAKE2b。swift-crypto 不公开 BLAKE2b，
// 因此这里内置一份标准实现。支持任意输出长度（1..64）。
// =============================================================================

import Foundation

/// BLAKE2b 哈希（无 key 模式，可变摘要长度）。
struct Blake2b {
    // 初始向量。
    private static let IV: [UInt64] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ]

    // sigma 置换表（12 轮）。
    private static let SIGMA: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    ]

    private var h: [UInt64]
    private var t: [UInt64] = [0, 0]      // 已处理字节计数（128 位）。
    private var buf = [UInt8](repeating: 0, count: 128)
    private var bufLen = 0
    private let outLen: Int

    /// 创建一个输出 outLen 字节的 BLAKE2b（无 key）。
    init(outLen: Int) {
        precondition(outLen >= 1 && outLen <= 64, "BLAKE2b outLen must be 1..64")
        self.outLen = outLen
        h = Blake2b.IV
        // 参数块：digest_length ‖ key_length(0) ‖ fanout(1) ‖ depth(1)。
        h[0] ^= 0x0101_0000 ^ UInt64(outLen)
    }

    /// 喂入数据。
    mutating func update(_ data: [UInt8]) {
        var i = 0
        while i < data.count {
            if bufLen == 128 {
                // 缓冲满，压缩（非末块）。
                incrementCounter(128)
                compress(last: false)
                bufLen = 0
            }
            let take = min(128 - bufLen, data.count - i)
            for j in 0..<take {
                buf[bufLen + j] = data[i + j]
            }
            bufLen += take
            i += take
        }
    }

    /// 结束并返回摘要。
    mutating func finalize() -> [UInt8] {
        incrementCounter(UInt64(bufLen))
        // 末块剩余填 0。
        for j in bufLen..<128 {
            buf[j] = 0
        }
        compress(last: true)
        // 输出小端 h，取前 outLen 字节。
        var out = [UInt8]()
        out.reserveCapacity(h.count * 8)
        for word in h {
            for b in 0..<8 {
                out.append(UInt8(truncatingIfNeeded: word >> (8 * b)))
            }
        }
        return Array(out.prefix(outLen))
    }

    /// 一次性哈希便捷方法。
    static func hash(_ data: [UInt8], outLen: Int) -> [UInt8] {
        var s = Blake2b(outLen: outLen)
        s.update(data)
        return s.finalize()
    }

    private mutating func incrementCounter(_ inc: UInt64) {
        let (newLow, overflow) = t[0].addingReportingOverflow(inc)
        t[0] = newLow
        if overflow { t[1] &+= 1 }
    }

    private mutating func compress(last: Bool) {
        // 把 128 字节缓冲读成 16 个小端 u64。
        var m = [UInt64](repeating: 0, count: 16)
        for i in 0..<16 {
            var w: UInt64 = 0
            for b in 0..<8 {
                w |= UInt64(buf[i * 8 + b]) << (8 * b)
            }
            m[i] = w
        }

        var v = [UInt64](repeating: 0, count: 16)
        for i in 0..<8 { v[i] = h[i] }
        for i in 0..<8 { v[8 + i] = Blake2b.IV[i] }
        v[12] ^= t[0]
        v[13] ^= t[1]
        if last { v[14] = ~v[14] }

        // 12 轮混合。
        for round in 0..<12 {
            let s = Blake2b.SIGMA[round]
            mix(&v, 0, 4, 8, 12, m[s[0]], m[s[1]])
            mix(&v, 1, 5, 9, 13, m[s[2]], m[s[3]])
            mix(&v, 2, 6, 10, 14, m[s[4]], m[s[5]])
            mix(&v, 3, 7, 11, 15, m[s[6]], m[s[7]])
            mix(&v, 0, 5, 10, 15, m[s[8]], m[s[9]])
            mix(&v, 1, 6, 11, 12, m[s[10]], m[s[11]])
            mix(&v, 2, 7, 8, 13, m[s[12]], m[s[13]])
            mix(&v, 3, 4, 9, 14, m[s[14]], m[s[15]])
        }

        for i in 0..<8 {
            h[i] ^= v[i] ^ v[i + 8]
        }
    }

    private func mix(_ v: inout [UInt64], _ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt64, _ y: UInt64) {
        v[a] = v[a] &+ v[b] &+ x
        v[d] = rotr(v[d] ^ v[a], 32)
        v[c] = v[c] &+ v[d]
        v[b] = rotr(v[b] ^ v[c], 24)
        v[a] = v[a] &+ v[b] &+ y
        v[d] = rotr(v[d] ^ v[a], 16)
        v[c] = v[c] &+ v[d]
        v[b] = rotr(v[b] ^ v[c], 63)
    }

    private func rotr(_ x: UInt64, _ n: UInt64) -> UInt64 {
        return (x >> n) | (x << (64 - n))
    }
}
