// =============================================================================
// Argon2.swift —— 纯 Swift Argon2id 实现（RFC 9106）。
//
// 为什么自带实现：Swift 生态缺少成熟、纯 Swift、可跨平台稳定构建的 Argon2id 库，
// 而口令解密（T9 夹具用 Argon2id）是 L3 能力的必需项。本实现严格按 RFC 9106：
//   - 仅实现 Argon2id（type = 2），版本 0x13（v19）。
//   - 使用内置 BLAKE2b（Blake2b.swift）作为 H 与变长 H'。
//
// 关键参数（来自 UCXE 头部 / UCX-FORMAT §8.1）：
//   - m（memory，KiB）、t（time/passes）、p（parallelism/lanes）。
//   - 输出 tagLength：AEAD 用 32，AES-CBC 用 64。
//
// 注意：本实现以正确性为先（非高度优化），对夹具的小输入足够快。
// =============================================================================

import Foundation

enum Argon2 {
    private static let ARGON2_TYPE_ID: UInt32 = 2     // Argon2id
    private static let ARGON2_VERSION: UInt32 = 0x13  // v19
    private static let BLOCK_SIZE = 1024              // 字节
    private static let QWORDS_IN_BLOCK = 128          // 1024/8
    private static let SYNC_POINTS = 4                // 每 pass 4 个 slice

    /// 派生密钥（Argon2id）。
    /// - Parameters:
    ///   - password: 口令（NFC 归一化后的 UTF-8 字节）。
    ///   - salt: 盐（本格式恒 16 字节）。
    ///   - memoryKib: 内存（KiB）。
    ///   - iterations: passes（time cost）。
    ///   - parallelism: lanes。
    ///   - tagLength: 输出字节数（32 或 64）。
    static func derive(
        password: [UInt8],
        salt: [UInt8],
        memoryKib: UInt32,
        iterations: UInt32,
        parallelism: UInt32,
        tagLength: Int
    ) -> [UInt8] {
        let p = Int(parallelism)
        let t = Int(iterations)

        // 1) 计算 memory blocks 数量 m'，按 RFC：m' = floor(m / (4*p)) * (4*p)，且 ≥ 8*p。
        var memoryBlocks = Int(memoryKib)
        if memoryBlocks < 8 * p { memoryBlocks = 8 * p }
        let segmentLength = memoryBlocks / (SYNC_POINTS * p)
        memoryBlocks = segmentLength * SYNC_POINTS * p
        let laneLength = segmentLength * SYNC_POINTS

        // 2) 计算 H0 = BLAKE2b( params ‖ ... )，64 字节。
        var h0Input = [UInt8]()
        appendLE32(&h0Input, UInt32(p))            // parallelism
        appendLE32(&h0Input, UInt32(tagLength))    // tag length
        appendLE32(&h0Input, memoryKib)            // memory（原始 m，KiB）
        appendLE32(&h0Input, UInt32(t))            // iterations
        appendLE32(&h0Input, ARGON2_VERSION)       // version
        appendLE32(&h0Input, ARGON2_TYPE_ID)       // type
        appendLE32(&h0Input, UInt32(password.count))
        h0Input.append(contentsOf: password)
        appendLE32(&h0Input, UInt32(salt.count))
        h0Input.append(contentsOf: salt)
        appendLE32(&h0Input, 0)                    // secret length = 0
        appendLE32(&h0Input, 0)                    // associated data length = 0
        let h0 = Blake2b.hash(h0Input, outLen: 64)

        // 3) 分配内存矩阵 B[p][laneLength]，每块 128 个 u64。
        var blocks = [[UInt64]](repeating: [UInt64](repeating: 0, count: QWORDS_IN_BLOCK), count: memoryBlocks)

        // 4) 初始化每条 lane 的前两块。
        for lane in 0..<p {
            // B[i][0] = H'( H0 ‖ LE32(0) ‖ LE32(i) )，1024 字节。
            var in0 = h0
            appendLE32(&in0, 0)
            appendLE32(&in0, UInt32(lane))
            let b0 = hPrime(in0, outLen: BLOCK_SIZE)
            blocks[lane * laneLength + 0] = bytesToQwords(b0)

            var in1 = h0
            appendLE32(&in1, 1)
            appendLE32(&in1, UInt32(lane))
            let b1 = hPrime(in1, outLen: BLOCK_SIZE)
            blocks[lane * laneLength + 1] = bytesToQwords(b1)
        }

        // 5) 主循环：passes × slices × lanes × 段内每块。
        for pass in 0..<t {
            for slice in 0..<SYNC_POINTS {
                for lane in 0..<p {
                    fillSegment(
                        blocks: &blocks,
                        pass: pass,
                        lane: lane,
                        slice: slice,
                        laneLength: laneLength,
                        segmentLength: segmentLength,
                        lanes: p,
                        passes: t
                    )
                }
            }
        }

        // 6) 最终块 C = B[0][last] XOR B[1][last] XOR ... XOR B[p-1][last]。
        var finalBlock = blocks[0 * laneLength + (laneLength - 1)]
        for lane in 1..<p {
            let last = blocks[lane * laneLength + (laneLength - 1)]
            for i in 0..<QWORDS_IN_BLOCK {
                finalBlock[i] ^= last[i]
            }
        }

        // 7) Tag = H'( C )，tagLength 字节。
        let cBytes = qwordsToBytes(finalBlock)
        return hPrime(cBytes, outLen: tagLength)
    }

    // -------------------------------------------------------------------------
    // 段填充
    // -------------------------------------------------------------------------

    private static func fillSegment(
        blocks: inout [[UInt64]],
        pass: Int,
        lane: Int,
        slice: Int,
        laneLength: Int,
        segmentLength: Int,
        lanes: Int,
        passes: Int
    ) {
        // Argon2id：第 0 pass 的前两个 slice 用 data-independent（Argon2i 风格地址生成），
        // 其余用 data-dependent（Argon2d 风格）。
        let dataIndependent = (pass == 0 && slice < 2)

        // 用于 data-independent 寻址的伪随机块（J1/J2 来自 G(zero, input)）。
        var addressBlock = [UInt64](repeating: 0, count: QWORDS_IN_BLOCK)
        var inputBlock = [UInt64](repeating: 0, count: QWORDS_IN_BLOCK)
        var zeroBlock = [UInt64](repeating: 0, count: QWORDS_IN_BLOCK)
        if dataIndependent {
            inputBlock[0] = UInt64(pass)
            inputBlock[1] = UInt64(lane)
            inputBlock[2] = UInt64(slice)
            inputBlock[3] = UInt64(blocks.count)       // total memory blocks
            inputBlock[4] = UInt64(passes)
            inputBlock[5] = UInt64(ARGON2_TYPE_ID)
        }

        // 段内的起始 index：pass0/slice0 时跳过前两块（已初始化）。
        var startingIndex = 0
        if pass == 0 && slice == 0 {
            startingIndex = 2
        }

        var addrCounter = 0
        for indexInSegment in startingIndex..<segmentLength {
            let currentOffset = lane * laneLength + slice * segmentLength + indexInSegment

            // 取伪随机字 J1/J2。
            let pseudoRand: UInt64
            if dataIndependent {
                // 每 128 块刷新一次 address block。
                if indexInSegment % QWORDS_IN_BLOCK == 0 || addrCounter == 0 {
                    inputBlock[6] &+= 1
                    // address = G(zero, G(zero, input))。
                    var tmp = [UInt64](repeating: 0, count: QWORDS_IN_BLOCK)
                    fillBlock(prev: zeroBlock, ref: inputBlock, out: &tmp, withXor: false)
                    fillBlock(prev: zeroBlock, ref: tmp, out: &addressBlock, withXor: false)
                }
                pseudoRand = addressBlock[indexInSegment % QWORDS_IN_BLOCK]
                addrCounter += 1
            } else {
                // data-dependent：用前一块的第一个字。
                let prevIndex = (currentOffset % laneLength == 0)
                    ? (lane * laneLength + laneLength - 1)
                    : (currentOffset - 1)
                pseudoRand = blocks[prevIndex][0]
            }

            // 计算参考块位置（reference lane / index）。
            let refLane: Int
            if pass == 0 && slice == 0 {
                refLane = lane
            } else {
                refLane = Int(UInt32(truncatingIfNeeded: pseudoRand >> 32) % UInt32(lanes))
            }

            let refIndex = computeRefIndex(
                pseudoRand: UInt32(truncatingIfNeeded: pseudoRand),
                pass: pass,
                slice: slice,
                lane: lane,
                refLane: refLane,
                indexInSegment: indexInSegment,
                segmentLength: segmentLength,
                laneLength: laneLength
            )

            let refBlockPos = refLane * laneLength + refIndex
            let prevPos = (currentOffset % laneLength == 0)
                ? (lane * laneLength + laneLength - 1)
                : (currentOffset - 1)

            let prevBlock = blocks[prevPos]
            let refBlock = blocks[refBlockPos]

            // 非首 pass 时新块与旧块 XOR 累积。
            let withXor = (pass != 0)
            var out = blocks[currentOffset]
            fillBlock(prev: prevBlock, ref: refBlock, out: &out, withXor: withXor)
            blocks[currentOffset] = out
        }
    }

    /// 计算 reference block 在其 lane 内的索引（RFC 9106 的相对位置映射）。
    private static func computeRefIndex(
        pseudoRand: UInt32,
        pass: Int,
        slice: Int,
        lane: Int,
        refLane: Int,
        indexInSegment: Int,
        segmentLength: Int,
        laneLength: Int
    ) -> Int {
        // 可引用区域大小 referenceAreaSize。
        var referenceAreaSize: Int
        if pass == 0 {
            if slice == 0 {
                referenceAreaSize = indexInSegment - 1
            } else if refLane == lane {
                referenceAreaSize = slice * segmentLength + indexInSegment - 1
            } else {
                referenceAreaSize = slice * segmentLength + (indexInSegment == 0 ? -1 : 0)
            }
        } else {
            if refLane == lane {
                referenceAreaSize = laneLength - segmentLength + indexInSegment - 1
            } else {
                referenceAreaSize = laneLength - segmentLength + (indexInSegment == 0 ? -1 : 0)
            }
        }
        if referenceAreaSize < 0 { referenceAreaSize = 0 }

        // 相对位置（J1 平方映射）。
        var relativePosition = UInt64(pseudoRand)
        relativePosition = (relativePosition &* relativePosition) >> 32
        relativePosition = UInt64(referenceAreaSize) - 1 - ((UInt64(referenceAreaSize) &* relativePosition) >> 32)

        // 起始位置（startPosition）。
        var startPosition = 0
        if pass != 0 {
            startPosition = (slice == SYNC_POINTS - 1) ? 0 : (slice + 1) * segmentLength
        }

        let absolutePosition = (startPosition + Int(relativePosition)) % laneLength
        return absolutePosition
    }

    // -------------------------------------------------------------------------
    // 压缩函数 G（fillBlock）
    // -------------------------------------------------------------------------

    /// out = (withXor ? out : 0) XOR P( prev XOR ref )，P 为 Argon2 的列/行置换。
    private static func fillBlock(prev: [UInt64], ref: [UInt64], out: inout [UInt64], withXor: Bool) {
        var r = [UInt64](repeating: 0, count: QWORDS_IN_BLOCK)
        for i in 0..<QWORDS_IN_BLOCK {
            r[i] = prev[i] ^ ref[i]
        }
        var block = r   // Z 初值 = R

        // 8 次行置换（每行 16 个 u64）。
        for i in 0..<8 {
            let o = 16 * i
            permutationP(&block, o + 0, o + 1, o + 2, o + 3, o + 4, o + 5, o + 6, o + 7,
                         o + 8, o + 9, o + 10, o + 11, o + 12, o + 13, o + 14, o + 15)
        }
        // 8 次列置换（跨行取列）。
        for i in 0..<8 {
            let o = 2 * i
            permutationP(&block, o + 0, o + 1, o + 16, o + 17, o + 32, o + 33, o + 48, o + 49,
                         o + 64, o + 65, o + 80, o + 81, o + 96, o + 97, o + 112, o + 113)
        }

        // out = withXor ? (out ^ R ^ Z) : (R ^ Z)。
        for i in 0..<QWORDS_IN_BLOCK {
            let v = r[i] ^ block[i]
            out[i] = withXor ? (out[i] ^ v) : v
        }
    }

    /// Argon2 的 P 置换（基于 BLAKE2b round function GB，作用于 16 个 u64）。
    private static func permutationP(
        _ b: inout [UInt64],
        _ i0: Int, _ i1: Int, _ i2: Int, _ i3: Int,
        _ i4: Int, _ i5: Int, _ i6: Int, _ i7: Int,
        _ i8: Int, _ i9: Int, _ i10: Int, _ i11: Int,
        _ i12: Int, _ i13: Int, _ i14: Int, _ i15: Int
    ) {
        gb(&b, i0, i4, i8, i12)
        gb(&b, i1, i5, i9, i13)
        gb(&b, i2, i6, i10, i14)
        gb(&b, i3, i7, i11, i15)
        gb(&b, i0, i5, i10, i15)
        gb(&b, i1, i6, i11, i12)
        gb(&b, i2, i7, i8, i13)
        gb(&b, i3, i4, i9, i14)
    }

    /// Argon2 的 GB 混合（注意带 64 位低乘的特殊加法）。
    private static func gb(_ v: inout [UInt64], _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
        v[a] = fBlaMka(v[a], v[b])
        v[d] = rotr64(v[d] ^ v[a], 32)
        v[c] = fBlaMka(v[c], v[d])
        v[b] = rotr64(v[b] ^ v[c], 24)
        v[a] = fBlaMka(v[a], v[b])
        v[d] = rotr64(v[d] ^ v[a], 16)
        v[c] = fBlaMka(v[c], v[d])
        v[b] = rotr64(v[b] ^ v[c], 63)
    }

    /// f_BLAMKA(x,y) = x + y + 2 * floor(x_lo) * floor(y_lo)（lo = 低 32 位）。
    private static func fBlaMka(_ x: UInt64, _ y: UInt64) -> UInt64 {
        let m: UInt64 = 0xFFFFFFFF
        let xy = (x & m) &* (y & m)
        return x &+ y &+ (2 &* xy)
    }

    private static func rotr64(_ x: UInt64, _ n: UInt64) -> UInt64 {
        return (x >> n) | (x << (64 - n))
    }

    // -------------------------------------------------------------------------
    // 变长哈希 H'（RFC 9106 §3.3）
    // -------------------------------------------------------------------------

    /// H'^T(A)：若 T ≤ 64 直接 BLAKE2b(T)；否则分块输出拼接。
    private static func hPrime(_ input: [UInt8], outLen: Int) -> [UInt8] {
        var prefixed = [UInt8]()
        appendLE32(&prefixed, UInt32(outLen))
        prefixed.append(contentsOf: input)

        if outLen <= 64 {
            return Blake2b.hash(prefixed, outLen: outLen)
        }

        // T > 64：r = ceil(T/32) - 2；先 V1 = BLAKE2b(64)，后续 Vi = BLAKE2b(V_{i-1},64)。
        var result = [UInt8]()
        var v = Blake2b.hash(prefixed, outLen: 64)
        result.append(contentsOf: v[0..<32])

        var remaining = outLen - 32
        while remaining > 64 {
            v = Blake2b.hash(v, outLen: 64)
            result.append(contentsOf: v[0..<32])
            remaining -= 32
        }
        // 末块：长度 = remaining（≤64）。
        let last = Blake2b.hash(v, outLen: remaining)
        result.append(contentsOf: last)
        return Array(result.prefix(outLen))
    }

    // -------------------------------------------------------------------------
    // 工具
    // -------------------------------------------------------------------------

    private static func appendLE32(_ arr: inout [UInt8], _ v: UInt32) {
        arr.append(UInt8(v & 0xff))
        arr.append(UInt8((v >> 8) & 0xff))
        arr.append(UInt8((v >> 16) & 0xff))
        arr.append(UInt8((v >> 24) & 0xff))
    }

    /// 1024 字节 → 128 个小端 u64。
    private static func bytesToQwords(_ bytes: [UInt8]) -> [UInt64] {
        var q = [UInt64](repeating: 0, count: QWORDS_IN_BLOCK)
        for i in 0..<QWORDS_IN_BLOCK {
            var w: UInt64 = 0
            for b in 0..<8 {
                w |= UInt64(bytes[i * 8 + b]) << (8 * b)
            }
            q[i] = w
        }
        return q
    }

    /// 128 个 u64 → 1024 字节小端。
    private static func qwordsToBytes(_ q: [UInt64]) -> [UInt8] {
        var bytes = [UInt8]()
        bytes.reserveCapacity(BLOCK_SIZE)
        for w in q {
            for b in 0..<8 {
                bytes.append(UInt8(truncatingIfNeeded: w >> (8 * b)))
            }
        }
        return bytes
    }
}
