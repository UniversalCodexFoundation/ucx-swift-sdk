// =============================================================================
// Blake3.swift —— 纯 Swift 的 BLAKE3 哈希实现。
//
// 为什么自带实现：BLAKE3 是 MVP 的唯一硬依赖（UCX-FORMAT §10），但某些平台缺少
// 稳定可用的 SwiftPM binding。为保证本 SDK 在任意平台都能构建/运行，这里内置一份
// 严格遵循 BLAKE3 官方规范（https://github.com/BLAKE3-team/BLAKE3-specs）的实现。
//
// 仅实现一次性哈希（无 keyed/derive_key 模式，无增量更新需求之外的扩展输出），
// 输出固定 32 字节，足够覆盖：
//   - MANIFEST 完整性摘要（§5）
//   - SF 的 manifest 摘要（§6.1）
//   - Layer2 分块/顶层摘要（§6.2.2）
//   - 证书指纹（§6.3）
//
// 实现要点（与官方规范对齐）：
//   - 输入分成 1024 字节的 chunk，每 chunk 内分 16 个 64 字节 block。
//   - 每 block 用 compression function 压缩；chunk 内链式传递 CV。
//   - chunk 间用二叉 Merkle 树（parent 节点）归并，最终根节点输出。
//   - 域分隔标志：CHUNK_START / CHUNK_END / PARENT / ROOT。
// =============================================================================

import Foundation

/// BLAKE3 一次性哈希器（32 字节输出）。
public enum Blake3 {
    // ---- 常量 ----
    // 初始向量 IV（与 BLAKE2s 相同的前 8 个 SHA-256 常量）。
    private static let IV: [UInt32] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ]

    // 消息置换表（每轮按此重排消息字）。
    private static let MSG_PERMUTATION: [Int] = [
        2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8,
    ]

    // 域分隔标志位。
    private static let CHUNK_START: UInt32 = 1 << 0
    private static let CHUNK_END: UInt32 = 1 << 1
    private static let PARENT: UInt32 = 1 << 2
    private static let ROOT: UInt32 = 1 << 3

    private static let BLOCK_LEN = 64
    private static let CHUNK_LEN = 1024

    /// 计算输入的 BLAKE3 哈希，返回 32 字节摘要。
    public static func hash(_ input: Data) -> [UInt8] {
        return hash([UInt8](input))
    }

    /// 计算输入的 BLAKE3 哈希，返回 32 字节摘要。
    public static func hash(_ input: [UInt8]) -> [UInt8] {
        // 把输入切成 CHUNK_LEN(1024) 的 chunk，逐个压成 chunk 的链值（CV，8×u32）。
        // 然后用 Merkle 树合并所有 chunk CV，得到根输出。
        var chunkCVs: [[UInt32]] = []

        if input.isEmpty {
            // 空输入：一个空 chunk，chunkCounter=0。
            chunkCVs.append(chunkChainingValue(chunk: [], chunkCounter: 0))
        } else {
            var offset = 0
            var chunkCounter: UInt64 = 0
            while offset < input.count {
                let end = min(offset + CHUNK_LEN, input.count)
                let chunk = Array(input[offset..<end])
                chunkCVs.append(chunkChainingValue(chunk: chunk, chunkCounter: chunkCounter))
                offset = end
                chunkCounter += 1
            }
        }

        // 若只有一个 chunk：它本身就是根，需要用 ROOT 标志重算其最后一个 block 的输出。
        // 为简化，chunkChainingValue 在“非根”路径返回 CV；这里对树进行根化处理。
        if chunkCVs.count == 1 {
            // 单 chunk：根输出 = 重新压缩该 chunk 的最后 block 并带 ROOT 标志。
            // 我们用专门的根路径重算。
            return rootHashSingleChunk(input)
        }

        // 多 chunk：自底向上合并成 Merkle 树。
        // 每层把相邻两个 CV 用 parent 压缩合并；奇数个时最后一个直接进入上一层。
        var nodes = chunkCVs
        while nodes.count > 2 {
            var next: [[UInt32]] = []
            var i = 0
            while i + 1 < nodes.count {
                next.append(parentChainingValue(left: nodes[i], right: nodes[i + 1]))
                i += 2
            }
            if i < nodes.count {
                next.append(nodes[i]) // 落单节点上浮
            }
            nodes = next
        }
        // 最后剩两个节点 → 根 parent，带 ROOT 标志输出。
        let rootWords = parentOutputRoot(left: nodes[0], right: nodes[1])
        return wordsToBytes(rootWords, count: 32)
    }

    /// 单 chunk（≤1024 字节）的根哈希：最后一个 block 压缩时带 CHUNK_END|ROOT。
    private static func rootHashSingleChunk(_ chunk: [UInt8]) -> [UInt8] {
        var cv = IV
        var blockOffset = 0
        let total = chunk.count
        var blocksProcessed = 0
        // chunk 至少有一个 block（空输入算一个空 block）。
        repeat {
            let end = min(blockOffset + BLOCK_LEN, total)
            var block = Array(chunk[blockOffset..<end])
            let blockLen = block.count
            // 末块补零到 64 字节。
            if block.count < BLOCK_LEN {
                block.append(contentsOf: repeatElement(0, count: BLOCK_LEN - block.count))
            }
            var flags: UInt32 = 0
            if blocksProcessed == 0 { flags |= CHUNK_START }
            let isLast = (end >= total)
            if isLast { flags |= CHUNK_END | ROOT }

            let words = compress(
                chainingValue: cv,
                blockWords: bytesToWords(block),
                counter: 0,
                blockLen: UInt32(blockLen),
                flags: flags
            )
            if isLast {
                return wordsToBytes(words, count: 32)
            } else {
                cv = Array(words[0..<8])
            }
            blockOffset = end
            blocksProcessed += 1
        } while blockOffset < total
        // 不会到达（空输入在循环内即返回）。
        return wordsToBytes(cv, count: 32)
    }

    /// 计算一个完整/部分 chunk 的链值（非根）。
    private static func chunkChainingValue(chunk: [UInt8], chunkCounter: UInt64) -> [UInt32] {
        var cv = IV
        var blockOffset = 0
        let total = chunk.count
        var blocksProcessed = 0
        if total == 0 {
            // 空 chunk：单个空 block，CHUNK_START|CHUNK_END，blockLen=0。
            let words = compress(
                chainingValue: cv,
                blockWords: bytesToWords(Array(repeating: 0, count: BLOCK_LEN)),
                counter: chunkCounter,
                blockLen: 0,
                flags: CHUNK_START | CHUNK_END
            )
            return Array(words[0..<8])
        }
        while blockOffset < total {
            let end = min(blockOffset + BLOCK_LEN, total)
            var block = Array(chunk[blockOffset..<end])
            let blockLen = block.count
            if block.count < BLOCK_LEN {
                block.append(contentsOf: repeatElement(0, count: BLOCK_LEN - block.count))
            }
            var flags: UInt32 = 0
            if blocksProcessed == 0 { flags |= CHUNK_START }
            if end >= total { flags |= CHUNK_END }
            let words = compress(
                chainingValue: cv,
                blockWords: bytesToWords(block),
                counter: chunkCounter,
                blockLen: UInt32(blockLen),
                flags: flags
            )
            cv = Array(words[0..<8])
            blockOffset = end
            blocksProcessed += 1
        }
        return cv
    }

    /// parent 节点（非根）：把左右两个 8 字 CV 拼成 64 字节 block 压缩。
    private static func parentChainingValue(left: [UInt32], right: [UInt32]) -> [UInt32] {
        var blockWords = left
        blockWords.append(contentsOf: right)
        let words = compress(
            chainingValue: IV,
            blockWords: blockWords,
            counter: 0,
            blockLen: UInt32(BLOCK_LEN),
            flags: PARENT
        )
        return Array(words[0..<8])
    }

    /// 根 parent：同 parent，但带 ROOT 标志，输出 16 字（取前 8 字即 32 字节）。
    private static func parentOutputRoot(left: [UInt32], right: [UInt32]) -> [UInt32] {
        var blockWords = left
        blockWords.append(contentsOf: right)
        return compress(
            chainingValue: IV,
            blockWords: blockWords,
            counter: 0,
            blockLen: UInt32(BLOCK_LEN),
            flags: PARENT | ROOT
        )
    }

    // ---- 压缩函数 ----

    /// BLAKE3 压缩函数，返回 16 个 u32（前 8 字为 CV / 输出）。
    private static func compress(
        chainingValue cv: [UInt32],
        blockWords m: [UInt32],
        counter: UInt64,
        blockLen: UInt32,
        flags: UInt32
    ) -> [UInt32] {
        var state: [UInt32] = [
            cv[0], cv[1], cv[2], cv[3],
            cv[4], cv[5], cv[6], cv[7],
            IV[0], IV[1], IV[2], IV[3],
            UInt32(truncatingIfNeeded: counter),
            UInt32(truncatingIfNeeded: counter >> 32),
            blockLen,
            flags,
        ]
        var block = m

        // 7 轮，每轮 8 次 g（4 列 + 4 对角）。
        for round in 0..<7 {
            roundFn(&state, block)
            if round < 6 {
                block = permute(block)
            }
        }

        // 输出：state[i] ^= state[i+8]（前 8 字）；state[i+8] ^= cv[i]（后 8 字）。
        for i in 0..<8 {
            state[i] ^= state[i + 8]
            state[i + 8] ^= cv[i]
        }
        return state
    }

    /// 一整轮 = 4 次列混合 + 4 次对角混合。
    private static func roundFn(_ state: inout [UInt32], _ m: [UInt32]) {
        // 列。
        g(&state, 0, 4, 8, 12, m[0], m[1])
        g(&state, 1, 5, 9, 13, m[2], m[3])
        g(&state, 2, 6, 10, 14, m[4], m[5])
        g(&state, 3, 7, 11, 15, m[6], m[7])
        // 对角。
        g(&state, 0, 5, 10, 15, m[8], m[9])
        g(&state, 1, 6, 11, 12, m[10], m[11])
        g(&state, 2, 7, 8, 13, m[12], m[13])
        g(&state, 3, 4, 9, 14, m[14], m[15])
    }

    /// 混合函数 g。
    private static func g(_ s: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int, _ mx: UInt32, _ my: UInt32) {
        s[a] = s[a] &+ s[b] &+ mx
        s[d] = rotr(s[d] ^ s[a], 16)
        s[c] = s[c] &+ s[d]
        s[b] = rotr(s[b] ^ s[c], 12)
        s[a] = s[a] &+ s[b] &+ my
        s[d] = rotr(s[d] ^ s[a], 8)
        s[c] = s[c] &+ s[d]
        s[b] = rotr(s[b] ^ s[c], 7)
    }

    /// 按 MSG_PERMUTATION 重排消息字。
    private static func permute(_ m: [UInt32]) -> [UInt32] {
        var out = [UInt32](repeating: 0, count: 16)
        for i in 0..<16 {
            out[i] = m[MSG_PERMUTATION[i]]
        }
        return out
    }

    // ---- 工具 ----

    /// 右循环。
    private static func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 {
        return (x >> n) | (x << (32 - n))
    }

    /// 64 字节 → 16 个小端 u32。
    private static func bytesToWords(_ bytes: [UInt8]) -> [UInt32] {
        var words = [UInt32](repeating: 0, count: 16)
        for i in 0..<16 {
            let o = i * 4
            words[i] = UInt32(bytes[o])
                | (UInt32(bytes[o + 1]) << 8)
                | (UInt32(bytes[o + 2]) << 16)
                | (UInt32(bytes[o + 3]) << 24)
        }
        return words
    }

    /// u32 数组 → 小端字节，取前 count 字节。
    private static func wordsToBytes(_ words: [UInt32], count: Int) -> [UInt8] {
        var bytes = [UInt8]()
        bytes.reserveCapacity(words.count * 4)
        for w in words {
            bytes.append(UInt8(truncatingIfNeeded: w))
            bytes.append(UInt8(truncatingIfNeeded: w >> 8))
            bytes.append(UInt8(truncatingIfNeeded: w >> 16))
            bytes.append(UInt8(truncatingIfNeeded: w >> 24))
        }
        return Array(bytes.prefix(count))
    }
}
