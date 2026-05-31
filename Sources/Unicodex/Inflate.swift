// =============================================================================
// Inflate.swift —— 纯 Swift 的 raw DEFLATE 解压（RFC 1951）。
//
// 为什么自带实现：ZIP 中 DEFLATE 条目是**无 zlib 头**的 raw deflate 流。为保证本 SDK
// 在任意平台都能解析归档（不依赖平台压缩库的细节差异），这里内置标准 inflate：
//   - 支持 stored(00) / fixed Huffman(01) / dynamic Huffman(10) 三种块类型。
//   - 输出与 zip crate 解压结果逐字节一致（整数完整性校验依赖于此）。
// =============================================================================

import Foundation

enum Inflate {
    /// 位读取器（DEFLATE 自低位起读）。
    private struct BitReader {
        let data: [UInt8]
        var bytePos = 0
        var bitBuf: UInt32 = 0
        var bitCount = 0

        init(_ data: [UInt8]) { self.data = data }

        /// 读 n 位（LSB-first），返回整数。
        mutating func bits(_ n: Int) throws -> Int {
            while bitCount < n {
                guard bytePos < data.count else {
                    throw UcxError.parseError("inflate: unexpected EOF")
                }
                bitBuf |= UInt32(data[bytePos]) << bitCount
                bytePos += 1
                bitCount += 8
            }
            let value = Int(bitBuf & ((1 << n) - 1))
            bitBuf >>= n
            bitCount -= n
            return value
        }

        /// 丢弃到字节边界（用于 stored 块）。
        mutating func alignToByte() {
            bitBuf = 0
            bitCount = 0
        }
    }

    /// 规范 Huffman 解码表。
    private struct Huffman {
        // 按码长构建的快速查表：counts[len] 与 symbol 排序。
        let counts: [Int]       // 每个码长的符号数
        let symbols: [Int]      // 按 (len, symbol) 排序的符号

        init(codeLengths: [Int]) {
            let maxBits = 15
            var counts = [Int](repeating: 0, count: maxBits + 1)
            for len in codeLengths where len > 0 {
                counts[len] += 1
            }
            // offsets。
            var offsets = [Int](repeating: 0, count: maxBits + 2)
            for len in 1...maxBits {
                offsets[len + 1] = offsets[len] + counts[len]
            }
            var symbols = [Int](repeating: 0, count: codeLengths.count)
            for (sym, len) in codeLengths.enumerated() where len > 0 {
                symbols[offsets[len]] = sym
                offsets[len] += 1
            }
            self.counts = counts
            self.symbols = symbols
        }

        /// 解码一个符号。
        func decode(_ br: inout BitReader) throws -> Int {
            var code = 0
            var first = 0
            var index = 0
            for len in 1...15 {
                code |= try br.bits(1)
                let count = counts[len]
                if code - first < count {
                    return symbols[index + (code - first)]
                }
                index += count
                first += count
                first <<= 1
                code <<= 1
            }
            throw UcxError.parseError("inflate: bad Huffman code")
        }
    }

    // 长度/距离的基值与额外位（RFC 1951）。
    private static let lengthBase: [Int] = [
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258,
    ]
    private static let lengthExtra: [Int] = [
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0,
    ]
    private static let distBase: [Int] = [
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577,
    ]
    private static let distExtra: [Int] = [
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13,
    ]
    // 动态块码长顺序。
    private static let codeLengthOrder: [Int] = [16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15]

    /// 解压输出的最大字节数上限（512 MiB），防止 zip bomb 消耗过多内存。
    private static let maxDecompressedSize = 512 * 1024 * 1024

    /// 解压 raw deflate 流；expectedSize 用于预分配（非强制）。
    static func inflate(_ input: [UInt8], expectedSize: Int) throws -> [UInt8] {
        var br = BitReader(input)
        var out = [UInt8]()
        out.reserveCapacity(max(min(expectedSize, maxDecompressedSize), 64))

        var finalBlock = false
        while !finalBlock {
            finalBlock = (try br.bits(1)) == 1
            let blockType = try br.bits(2)
            switch blockType {
            case 0:
                try inflateStored(&br, &out)
            case 1:
                try inflateHuffman(&br, &out, huff: fixedHuffman())
            case 2:
                try inflateHuffman(&br, &out, huff: try dynamicHuffman(&br))
            default:
                throw UcxError.parseError("inflate: bad block type 3")
            }
        }
        return out
    }

    /// stored（未压缩）块。
    private static func inflateStored(_ br: inout BitReader, _ out: inout [UInt8]) throws {
        br.alignToByte()
        guard br.bytePos + 4 <= br.data.count else {
            throw UcxError.parseError("inflate: stored header EOF")
        }
        let len = Int(br.data[br.bytePos]) | (Int(br.data[br.bytePos + 1]) << 8)
        let nlen = Int(br.data[br.bytePos + 2]) | (Int(br.data[br.bytePos + 3]) << 8)
        // [SECURITY] RFC 1951：NLEN 是 LEN 的一补数，验证数据完整性。
        guard nlen == (len ^ 0xFFFF) else {
            throw UcxError.parseError("inflate: stored block NLEN complement mismatch")
        }
        br.bytePos += 4   // 跳过 LEN(2) + NLEN(2)
        guard br.bytePos + len <= br.data.count else {
            throw UcxError.parseError("inflate: stored data EOF")
        }
        out.append(contentsOf: br.data[br.bytePos..<br.bytePos + len])
        br.bytePos += len
        // [SECURITY] 解压大小限制：防止 zip bomb。
        guard out.count <= maxDecompressedSize else {
            throw UcxError.parseError("inflate: decompressed size exceeds limit")
        }
    }

    /// 固定 Huffman 表（缓存）。
    private static func fixedHuffman() -> (lit: Huffman, dist: Huffman) {
        // 字面/长度码长：0-143=8, 144-255=9, 256-279=7, 280-287=8。
        var litLens = [Int](repeating: 0, count: 288)
        for i in 0..<144 { litLens[i] = 8 }
        for i in 144..<256 { litLens[i] = 9 }
        for i in 256..<280 { litLens[i] = 7 }
        for i in 280..<288 { litLens[i] = 8 }
        // 距离码长全 5。
        let distLens = [Int](repeating: 5, count: 30)
        return (Huffman(codeLengths: litLens), Huffman(codeLengths: distLens))
    }

    /// 动态 Huffman 表。
    private static func dynamicHuffman(_ br: inout BitReader) throws -> (lit: Huffman, dist: Huffman) {
        let hlit = try br.bits(5) + 257
        let hdist = try br.bits(5) + 1
        let hclen = try br.bits(4) + 4

        // 读取码长码的码长。
        var clCodeLengths = [Int](repeating: 0, count: 19)
        for i in 0..<hclen {
            clCodeLengths[codeLengthOrder[i]] = try br.bits(3)
        }
        let clHuff = Huffman(codeLengths: clCodeLengths)

        // 解码 hlit+hdist 个码长（含重复指令 16/17/18）。
        var lengths = [Int]()
        lengths.reserveCapacity(hlit + hdist)
        while lengths.count < hlit + hdist {
            let sym = try clHuff.decode(&br)
            if sym < 16 {
                lengths.append(sym)
            } else if sym == 16 {
                guard let last = lengths.last else { throw UcxError.parseError("inflate: bad repeat") }
                let repeatCount = try br.bits(2) + 3
                for _ in 0..<repeatCount { lengths.append(last) }
            } else if sym == 17 {
                let repeatCount = try br.bits(3) + 3
                for _ in 0..<repeatCount { lengths.append(0) }
            } else {  // 18
                let repeatCount = try br.bits(7) + 11
                for _ in 0..<repeatCount { lengths.append(0) }
            }
        }
        guard lengths.count == hlit + hdist else {
            throw UcxError.parseError("inflate: code length count mismatch")
        }
        let litHuff = Huffman(codeLengths: Array(lengths[0..<hlit]))
        let distHuff = Huffman(codeLengths: Array(lengths[hlit..<(hlit + hdist)]))
        return (litHuff, distHuff)
    }

    /// 用给定的 lit/dist 表解压一个 Huffman 块。
    private static func inflateHuffman(_ br: inout BitReader, _ out: inout [UInt8], huff: (lit: Huffman, dist: Huffman)) throws {
        while true {
            let sym = try huff.lit.decode(&br)
            if sym == 256 {
                return  // 块结束。
            } else if sym < 256 {
                out.append(UInt8(sym))
                // [SECURITY] 解压大小限制：防止 zip bomb。
                if out.count > maxDecompressedSize {
                    throw UcxError.parseError("inflate: decompressed size exceeds limit")
                }
            } else {
                // 长度/距离对。
                let lenIdx = sym - 257
                guard lenIdx < lengthBase.count else {
                    throw UcxError.parseError("inflate: bad length symbol")
                }
                let length = lengthBase[lenIdx] + (try br.bits(lengthExtra[lenIdx]))
                let distSym = try huff.dist.decode(&br)
                guard distSym < distBase.count else {
                    throw UcxError.parseError("inflate: bad distance symbol")
                }
                let distance = distBase[distSym] + (try br.bits(distExtra[distSym]))
                guard distance <= out.count else {
                    throw UcxError.parseError("inflate: distance too far back")
                }
                // 回拷（可能重叠）。
                let start = out.count - distance
                for k in 0..<length {
                    out.append(out[start + k])
                }
                // [SECURITY] 解压大小限制：防止 zip bomb。
                if out.count > maxDecompressedSize {
                    throw UcxError.parseError("inflate: decompressed size exceeds limit")
                }
            }
        }
    }
}
