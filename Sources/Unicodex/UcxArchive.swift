// =============================================================================
// UcxArchive.swift —— SDK 主入口（对齐 SDK-API.md §4）。
//
// open()/openBytes() 返回 UcxArchive 句柄，已解析 codex / structure / manifest。
// 提供章节读取、完整性校验、签名验证、解密便捷方法。
// 模块级解密函数 isUcxe / decryptWithKey / decryptWithPassphrase 作用于 UCXE 字节。
// =============================================================================

import Foundation

/// 打开的 UCX 归档句柄。
public final class UcxArchive {
    /// 作品元数据（codex.json）。
    public let codex: Codex
    /// 内容结构（struct.json）。
    public let structure: Structure
    /// 文件哈希清单（MANIFEST.MF）。
    public let manifest: Manifest
    /// 来源文件路径（openBytes 时为 nil）。
    public let filePath: String?

    /// 低层 ZIP 读取器（内部使用）。
    private let zip: ZipReader
    /// MANIFEST.MF 的原始字节（签名验证需要）。
    private let manifestBytes: [UInt8]

    // -------------------------------------------------------------------------
    // 打开与解析
    // -------------------------------------------------------------------------

    /// 从文件路径打开归档。
    public static func open(_ path: String) throws -> UcxArchive {
        let url = URL(fileURLWithPath: path)
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch {
            throw UcxError.ioError("cannot read file: \(path): \(error)")
        }
        return try UcxArchive(bytes: [UInt8](data), filePath: path)
    }

    /// 从内存字节打开归档。
    public static func openBytes(_ data: [UInt8]) throws -> UcxArchive {
        return try UcxArchive(bytes: data, filePath: nil)
    }

    /// 内部初始化：校验 ZIP magic / mimetype，解析 manifest / codex / struct。
    private init(bytes: [UInt8], filePath: String?) throws {
        self.filePath = filePath

        // 1) 解析 ZIP（含 offset-0 magic 校验）。
        let zip = try ZipReader(bytes)
        self.zip = zip

        // 2) mimetype 必须是第一个条目、STORED、值匹配（trim 尾随空白）。
        guard let first = zip.entries.first else {
            throw UcxError.invalidFormat("empty ZIP")
        }
        guard first.name == "mimetype" else {
            throw UcxError.invalidFormat("first entry is not 'mimetype'")
        }
        guard first.compressionMethod == 0 else {
            throw UcxError.invalidFormat("mimetype must be STORED")
        }
        let mimeBytes = try zip.readEntryData(first)
        let mime = String(bytes: mimeBytes, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard mime == UcxConstants.mimetype else {
            throw UcxError.invalidFormat("bad mimetype: \(mime)")
        }

        // 3) 解析 MANIFEST.MF。
        guard zip.hasEntry("META-INF/MANIFEST.MF") else {
            throw UcxError.invalidFormat("missing META-INF/MANIFEST.MF")
        }
        let manifestBytes = try zip.readEntry("META-INF/MANIFEST.MF")
        self.manifestBytes = manifestBytes
        self.manifest = try ManifestParser.parse(Data(manifestBytes))

        // 4) 解析 codex.json / struct.json。
        guard zip.hasEntry("metadata/codex.json") else {
            throw UcxError.invalidFormat("missing metadata/codex.json")
        }
        let codexBytes = try zip.readEntry("metadata/codex.json")
        self.codex = try JSONParsing.parseCodex(Data(codexBytes))

        guard zip.hasEntry("content/struct.json") else {
            throw UcxError.invalidFormat("missing content/struct.json")
        }
        let structBytes = try zip.readEntry("content/struct.json")
        self.structure = try JSONParsing.parseStructure(Data(structBytes))
    }

    // -------------------------------------------------------------------------
    // 结构访问
    // -------------------------------------------------------------------------

    /// 深度优先扁平化所有 leaf 章节（按文档顺序）。
    public func chapters() -> [Chapter] {
        var result: [Chapter] = []
        func walk(_ nodes: [StructureNode]) {
            for node in nodes {
                if let file = node.file {
                    // leaf：有 file。
                    result.append(Chapter(title: node.title, file: file, path: "content/\(file)"))
                } else if let children = node.children {
                    walk(children)
                }
            }
        }
        walk(structure.nodes)
        return result
    }

    /// 归档内全部条目名（按写入顺序）。
    public func listFiles() -> [String] {
        return zip.names
    }

    // -------------------------------------------------------------------------
    // 章节读取
    // -------------------------------------------------------------------------

    /// 读取 content/{file} 的原始字节（可能是 UCXE 密文）。
    public func readChapter(_ file: String) throws -> [UInt8] {
        let path = "content/\(file)"
        guard zip.hasEntry(path) else {
            throw UcxError.notFound("chapter not found: \(path)")
        }
        return try zip.readEntry(path)
    }

    /// 读取章节并 UTF-8 解码为字符串。
    public func readChapterText(_ file: String) throws -> String {
        let bytes = try readChapter(file)
        guard let s = String(bytes: bytes, encoding: .utf8) else {
            throw UcxError.parseError("chapter not valid UTF-8: \(file)")
        }
        return s
    }

    /// content/{file} 前 4 字节是否等于 UCXE magic。
    public func isChapterEncrypted(_ file: String) throws -> Bool {
        let bytes = try readChapter(file)
        return Unicodex.isUcxe(bytes)
    }

    // -------------------------------------------------------------------------
    // 完整性校验
    // -------------------------------------------------------------------------

    /// 对每个 manifest 条目：BLAKE3(解压字节) → Base64 → 比对 digest。
    public func verifyIntegrity() throws -> IntegrityResult {
        var entries: [IntegrityEntry] = []
        var allValid = true
        for entry in manifest.entries {
            let expected = entry.digest
            let actual: String
            let valid: Bool
            if zip.hasEntry(entry.name) {
                let bytes = try zip.readEntry(entry.name)
                actual = Base64.encode(Blake3.hash(bytes))
                valid = (actual == expected)
            } else {
                actual = ""
                valid = false
            }
            if !valid { allValid = false }
            entries.append(IntegrityEntry(name: entry.name, expected: expected, actual: actual, valid: valid))
        }
        return IntegrityResult(valid: allValid, entries: entries)
    }

    // -------------------------------------------------------------------------
    // 签名验证
    // -------------------------------------------------------------------------

    /// Layer1（SF/EC Ed25519）+ Layer2（签名块 Ed25519），按 UCX-FORMAT §6。
    public func verifySignatures() -> SignatureResult {
        return SignatureVerifier.verify(zip: zip, manifestBytes: manifestBytes)
    }

    // -------------------------------------------------------------------------
    // 解密便捷方法
    // -------------------------------------------------------------------------

    /// 读 content/{file}，若为 UCXE 则用直接密钥解密；否则原样返回。
    public func readChapterDecryptedWithKey(_ file: String, key: [UInt8]) throws -> [UInt8] {
        let bytes = try readChapter(file)
        if Unicodex.isUcxe(bytes) {
            return try Unicodex.decryptWithKey(bytes, key: key)
        }
        return bytes
    }

    /// 读 content/{file}，若为 UCXE 则用口令解密；否则原样返回。
    public func readChapterDecryptedWithPassphrase(_ file: String, passphrase: String) throws -> [UInt8] {
        let bytes = try readChapter(file)
        if Unicodex.isUcxe(bytes) {
            return try Unicodex.decryptWithPassphrase(bytes, passphrase: passphrase)
        }
        return bytes
    }
}

// =============================================================================
// 模块级 API（命名空间 Unicodex）：解密函数与能力查询。
// =============================================================================

/// Unicodex 模块级 API 命名空间。
public enum Unicodex {
    /// 前 4 字节是否等于 UCXE magic。
    public static func isUcxe(_ data: [UInt8]) -> Bool {
        return Ucxe.isUcxe(data)
    }

    /// 直接密钥解密（KDF=None；AES-CBC 在此模式被拒）。key 必须 32 字节。
    public static func decryptWithKey(_ ucxe: [UInt8], key: [UInt8]) throws -> [UInt8] {
        return try Ucxe.decryptWithKey(ucxe, key: key)
    }

    /// 口令解密（NFC 归一化 → KDF → AEAD/CBC）。
    public static func decryptWithPassphrase(_ ucxe: [UInt8], passphrase: String) throws -> [UInt8] {
        return try Ucxe.decryptWithPassphrase(ucxe, passphrase: passphrase)
    }

    /// 能力矩阵（SDK-API.md §7）。本 Swift SDK 达到 L3（全功能）。
    public static func capabilities() -> Capabilities {
        return Capabilities(
            parse: true,
            integrity: true,                 // 内置 BLAKE3
            verifySignatures: true,          // swift-crypto Ed25519 + swift-certificates X.509
            decryptDirectKey: true,          // AES-GCM / ChaCha20-Poly1305（直接密钥）
            decryptPassphrase: true,         // Argon2id / PBKDF2 + AEAD/CBC
            algorithms: ["AES-256-GCM", "AES-256-CBC", "ChaCha20-Poly1305"],
            kdfs: ["argon2id", "pbkdf2"]
        )
    }
}
