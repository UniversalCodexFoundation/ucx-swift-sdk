// =============================================================================
// ZipReader.swift —— 低层 ZIP 读取器。
//
// 为什么自带实现而非全靠 ZIPFoundation：
//   - 解析（L1）只需读取解压后的条目字节，ZIPFoundation 足够；但
//   - Layer 2 签名验证（UCX-FORMAT §6.2）需要**原始 ZIP 字节级**信息：
//     EOCD 位置、Central Directory 偏移、签名块插入点（CD 前的 16 字节 magic 等）。
//   这些低层细节用一个自实现的 ZIP 解析器最可靠、最可移植，且不与 ZIPFoundation 冲突。
//
// 本读取器支持：
//   - 解析 EOCD（含 CD 偏移、条目数）。
//   - 遍历 Central Directory，得到每条目（名字、压缩方法、本地头偏移、压缩/未压缩大小）。
//   - 按需读取本地文件数据，DEFLATE 用 raw inflate（zlib 无头）解压。STORED 直接拷贝。
//
// DEFLATE 解压使用内置纯 Swift inflate（Inflate.swift），不依赖外部库。
// =============================================================================

import Foundation

/// ZIP 中央目录中的一条记录。
struct ZipEntry {
    let name: String
    let compressionMethod: UInt16     // 0 = STORED, 8 = DEFLATE
    let compressedSize: UInt64
    let uncompressedSize: UInt64
    let localHeaderOffset: UInt64
}

/// 低层 ZIP 读取器，持有整份归档字节。
struct ZipReader {
    let data: [UInt8]
    let entries: [ZipEntry]
    /// EOCD 中记录的 Central Directory 起始偏移（原始字节偏移）。
    let centralDirectoryOffset: UInt64
    /// EOCD 起始偏移。
    let eocdOffset: Int

    /// 解析整个归档。
    init(_ bytes: [UInt8]) throws {
        self.data = bytes

        // 校验 offset 0 必须是 ZIP 本地文件头魔数（UCX-FORMAT §1）。
        guard bytes.count >= 4, Array(bytes[0..<4]) == UcxConstants.zipMagic else {
            throw UcxError.invalidFormat("not a ZIP (no PK\\x03\\x04 at offset 0)")
        }

        // 反向扫描 EOCD（50 4B 05 06）。
        guard let eocd = ZipReader.findEOCD(bytes) else {
            throw UcxError.invalidFormat("ZIP: EOCD not found")
        }
        self.eocdOffset = eocd

        // EOCD 字段：偏移 10 = 条目数(u16)，偏移 16 = CD 偏移(u32)。
        let totalEntries = ZipReader.readU16(bytes, eocd + 10)
        let cdOffset = ZipReader.readU32(bytes, eocd + 16)
        self.centralDirectoryOffset = UInt64(cdOffset)

        // 遍历 Central Directory。
        var entries: [ZipEntry] = []
        var p = Int(cdOffset)
        for _ in 0..<totalEntries {
            guard p + 46 <= bytes.count else {
                throw UcxError.invalidFormat("ZIP: central directory truncated")
            }
            // CD 头魔数 50 4B 01 02。
            guard bytes[p] == 0x50, bytes[p + 1] == 0x4B, bytes[p + 2] == 0x01, bytes[p + 3] == 0x02 else {
                throw UcxError.invalidFormat("ZIP: bad central directory signature")
            }
            let method = ZipReader.readU16(bytes, p + 10)
            let compSize = UInt64(ZipReader.readU32(bytes, p + 20))
            let uncompSize = UInt64(ZipReader.readU32(bytes, p + 24))
            let nameLen = Int(ZipReader.readU16(bytes, p + 28))
            let extraLen = Int(ZipReader.readU16(bytes, p + 30))
            let commentLen = Int(ZipReader.readU16(bytes, p + 32))
            let localOffset = UInt64(ZipReader.readU32(bytes, p + 42))
            let nameStart = p + 46
            guard nameStart + nameLen <= bytes.count else {
                throw UcxError.invalidFormat("ZIP: name overruns buffer")
            }
            let nameBytes = Array(bytes[nameStart..<nameStart + nameLen])
            guard let name = String(bytes: nameBytes, encoding: .utf8) else {
                throw UcxError.invalidFormat("ZIP: non-UTF8 entry name")
            }
            // [P0 Zip-Slip] 对每个条目名执行安全路径验证，
            // 拒绝路径遍历、绝对路径、控制字符、Windows 保留设备名等。
            // 参考 Rust: ucx-types/src/path_safety.rs validate_safe_relative_path()。
            try ZipReader.validateSafePath(name)

            entries.append(ZipEntry(
                name: name,
                compressionMethod: method,
                compressedSize: compSize,
                uncompressedSize: uncompSize,
                localHeaderOffset: localOffset
            ))
            p = nameStart + nameLen + extraLen + commentLen
        }
        self.entries = entries
    }

    /// 条目名列表（按 CD 顺序，即写入顺序）。
    var names: [String] { entries.map { $0.name } }

    /// 读取指定条目的**解压后**字节。
    func readEntry(_ name: String) throws -> [UInt8] {
        guard let entry = entries.first(where: { $0.name == name }) else {
            throw UcxError.notFound("entry not found: \(name)")
        }
        return try readEntryData(entry)
    }

    /// 是否存在某条目。
    func hasEntry(_ name: String) -> Bool {
        return entries.contains { $0.name == name }
    }

    /// 读取条目数据（解析本地头以定位真实数据偏移，再按压缩方法解压）。
    func readEntryData(_ entry: ZipEntry) throws -> [UInt8] {
        let lho = Int(entry.localHeaderOffset)
        guard lho + 30 <= data.count else {
            throw UcxError.invalidFormat("ZIP: local header truncated")
        }
        // 本地头魔数 50 4B 03 04。
        guard data[lho] == 0x50, data[lho + 1] == 0x4B, data[lho + 2] == 0x03, data[lho + 3] == 0x04 else {
            throw UcxError.invalidFormat("ZIP: bad local header signature")
        }
        let nameLen = Int(ZipReader.readU16(data, lho + 26))
        let extraLen = Int(ZipReader.readU16(data, lho + 28))
        let dataStart = lho + 30 + nameLen + extraLen
        let compSize = Int(entry.compressedSize)
        guard dataStart + compSize <= data.count else {
            throw UcxError.invalidFormat("ZIP: entry data overruns buffer")
        }
        let compressed = Array(data[dataStart..<dataStart + compSize])

        switch entry.compressionMethod {
        case 0:   // STORED
            return compressed
        case 8:   // DEFLATE（raw，无 zlib 头）
            return try Inflate.inflate(compressed, expectedSize: Int(entry.uncompressedSize))
        default:
            throw UcxError.unsupported("ZIP compression method \(entry.compressionMethod)")
        }
    }

    // ---- 工具 ----

    /// 反向扫描定位 EOCD（50 4B 05 06）。返回其起始偏移。
    static func findEOCD(_ bytes: [UInt8]) -> Int? {
        // EOCD 最小 22 字节；comment 最大 65535，故从末尾向前最多扫 22+65535。
        let minEOCD = 22
        guard bytes.count >= minEOCD else { return nil }
        let scanStart = max(0, bytes.count - minEOCD - 65535)
        var i = bytes.count - minEOCD
        while i >= scanStart {
            if bytes[i] == 0x50, bytes[i + 1] == 0x4B, bytes[i + 2] == 0x05, bytes[i + 3] == 0x06 {
                // 校验 comment 长度与文件尾一致。
                let commentLen = Int(readU16(bytes, i + 20))
                if i + 22 + commentLen == bytes.count {
                    return i
                }
            }
            i -= 1
        }
        return nil
    }

    static func readU16(_ b: [UInt8], _ o: Int) -> UInt16 {
        return UInt16(b[o]) | (UInt16(b[o + 1]) << 8)
    }

    static func readU32(_ b: [UInt8], _ o: Int) -> UInt32 {
        return UInt32(b[o])
            | (UInt32(b[o + 1]) << 8)
            | (UInt32(b[o + 2]) << 16)
            | (UInt32(b[o + 3]) << 24)
    }

    // ---- Zip-Slip 路径安全验证 ----

    /// Windows 保留设备名集合（大写，不含扩展名）。
    /// 这些名字无论大小写、无论是否带扩展名，在 Windows 上都会被解析为设备。
    private static let windowsReservedNames: Set<String> = [
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ]

    /// 验证 ZIP 条目路径是安全的相对路径，拒绝可用于 Zip-Slip 攻击的恶意路径。
    ///
    /// 参考 Rust 实现：ucx-types/src/path_safety.rs:97-170 validate_safe_relative_path()。
    ///
    /// 拒绝条件：
    /// 1. 空字符串
    /// 2. 包含 code < 0x20 的控制字符（含 NUL）
    /// 3. 包含反斜杠 '\\'
    /// 4. 以 '/' 开头（POSIX 绝对路径）
    /// 5. 第二个字符是 ':'（Windows 驱动器前缀，如 "C:/"）
    /// 6. 任何路径段等于 ".."（父目录遍历）
    /// 7. 任何路径段匹配 Windows 保留设备名（大小写不敏感，带或不带扩展名）
    /// 8. 任何路径段以 '.' 或 ' ' 结尾（单独的 "." 段允许）
    static func validateSafePath(_ path: String) throws {
        // 1) 空字符串。
        guard !path.isEmpty else {
            throw UcxError.invalidFormat("ZIP: empty entry name")
        }

        // 2) 控制字符（code < 0x20）。
        for scalar in path.unicodeScalars {
            if scalar.value < 0x20 {
                throw UcxError.invalidFormat("ZIP: entry name contains control character: \(path)")
            }
        }

        // 3) 反斜杠。
        if path.contains("\\") {
            throw UcxError.invalidFormat("ZIP: entry name contains backslash: \(path)")
        }

        // 4) 以 '/' 开头（POSIX 绝对路径）。
        if path.hasPrefix("/") {
            throw UcxError.invalidFormat("ZIP: entry name is absolute path: \(path)")
        }

        // 5) Windows 驱动器前缀（第二个字符是 ':'，第一个是 ASCII 字母）。
        let chars = Array(path)
        if chars.count >= 2 && chars[1] == ":" {
            let first = chars[0]
            if (first >= "a" && first <= "z") || (first >= "A" && first <= "Z") {
                throw UcxError.invalidFormat("ZIP: entry name has Windows drive prefix: \(path)")
            }
        }

        // 逐段验证（以 '/' 分割）。
        let segments = path.split(separator: "/", omittingEmptySubsequences: false)
        for segment in segments {
            let seg = String(segment)
            // 空段（连续 '//'）跳过。
            if seg.isEmpty { continue }

            // 6) 父目录遍历。
            if seg == ".." {
                throw UcxError.invalidFormat("ZIP: entry name contains '..': \(path)")
            }

            // 7) Windows 保留设备名（大小写不敏感）。
            // 先尝试完整段名，再尝试去掉扩展名后的 stem。
            let upperSeg = seg.uppercased()
            if windowsReservedNames.contains(upperSeg) {
                throw UcxError.invalidFormat("ZIP: entry name contains reserved device name: \(path)")
            }
            // 带扩展名的保留名：如 "CON.txt" -> stem "CON"。
            if let dotIdx = upperSeg.firstIndex(of: ".") {
                let stem = String(upperSeg[upperSeg.startIndex..<dotIdx])
                if windowsReservedNames.contains(stem) {
                    throw UcxError.invalidFormat("ZIP: entry name contains reserved device name: \(path)")
                }
            }

            // 8) 段末尾的 '.' 或 ' '（单独的 "." 允许）。
            if seg != "." {
                if seg.hasSuffix(".") || seg.hasSuffix(" ") {
                    throw UcxError.invalidFormat("ZIP: entry name segment ends with dot or space: \(path)")
                }
            }
        }
    }
}
