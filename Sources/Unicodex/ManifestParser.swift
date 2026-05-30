// =============================================================================
// ManifestParser.swift —— 解析 META-INF/MANIFEST.MF（对齐 UCX-FORMAT §3）。
//
// 文本格式（RFC-822-ish）：
//   - 节由空行（"\n\n"）分隔。
//   - 行形如 "Key: Value"，解析器在第一个 ": "（冒号+空格）处拆分。
//   - 每行以 "\n" 结尾。
// 主节首：Manifest-Version / UCX-Version / Created-By? / Hash-Algorithm。
// 每文件节：Name / Size / {ALGO}-Digest / Encrypted? / Original-Size?。
//
// 摘要值是 Base64-standard(padded) 的原始哈希（NOT hex）。UCX-FORMAT §3.2。
// =============================================================================

import Foundation

enum ManifestParser {
    /// 解析 MANIFEST.MF 字节为 Manifest。
    static func parse(_ data: Data) throws -> Manifest {
        guard let text = String(data: data, encoding: .utf8) else {
            throw UcxError.parseError("MANIFEST.MF: not valid UTF-8")
        }
        // 统一换行：兼容 CRLF（先把 \r\n 视作 \n）。
        let normalized = text.replacingOccurrences(of: "\r\n", with: "\n")
        // 按空行切节。注意末尾可能有多余空行，过滤空白节。
        let sections = normalized
            .components(separatedBy: "\n\n")
            .map { $0.trimmingCharacters(in: CharacterSet.newlines) }
            .filter { !$0.isEmpty }

        guard let mainSection = sections.first else {
            throw UcxError.parseError("MANIFEST.MF: empty")
        }

        let mainAttrs = parseAttributes(mainSection)

        guard let manifestVersion = mainAttrs["Manifest-Version"] else {
            throw UcxError.parseError("MANIFEST.MF: missing Manifest-Version")
        }
        guard let ucxVersion = mainAttrs["UCX-Version"] else {
            throw UcxError.parseError("MANIFEST.MF: missing UCX-Version")
        }
        // 拒绝 MAJOR > 1。UCX-FORMAT §3.1。
        try checkUcxMajor(ucxVersion)

        guard let hashAlgorithm = mainAttrs["Hash-Algorithm"] else {
            throw UcxError.parseError("MANIFEST.MF: missing Hash-Algorithm")
        }
        let createdBy = mainAttrs["Created-By"]

        // 解析每文件节。摘要 header 名为 "{ALGO}-Digest"。
        let digestKey = "\(hashAlgorithm)-Digest"
        var entries: [ManifestEntry] = []
        for section in sections.dropFirst() {
            let attrs = parseAttributes(section)
            // 没有 Name 的节跳过（防御性）。
            guard let name = attrs["Name"] else { continue }
            guard let sizeStr = attrs["Size"], let size = UInt64(sizeStr) else {
                throw UcxError.parseError("MANIFEST.MF: invalid Size for \(name)")
            }
            guard let digest = attrs[digestKey] else {
                throw UcxError.parseError("MANIFEST.MF: missing \(digestKey) for \(name)")
            }
            let encrypted = (attrs["Encrypted"] == "true")
            let originalSize = attrs["Original-Size"].flatMap { UInt64($0) }
            entries.append(ManifestEntry(
                name: name,
                size: size,
                digest: digest,
                encrypted: encrypted,
                originalSize: originalSize
            ))
        }

        return Manifest(
            manifestVersion: manifestVersion,
            ucxVersion: ucxVersion,
            createdBy: createdBy,
            hashAlgorithm: hashAlgorithm,
            entries: entries
        )
    }

    /// 把一节文本解析为 key→value 字典。在第一个 ": " 处拆分。
    private static func parseAttributes(_ section: String) -> [String: String] {
        var dict: [String: String] = [:]
        for line in section.split(separator: "\n", omittingEmptySubsequences: true) {
            let s = String(line)
            // 在第一个 ": " 拆分（冒号后必须跟空格）。
            if let range = s.range(of: ": ") {
                let key = String(s[s.startIndex..<range.lowerBound])
                let value = String(s[range.upperBound...])
                dict[key] = value
            }
        }
        return dict
    }

    /// 校验 UCX-Version 的 MAJOR ≤ supportedUcxMajor。
    static func checkUcxMajor(_ version: String) throws {
        let majorStr = version.split(separator: ".").first.map(String.init) ?? version
        guard let major = Int(majorStr) else {
            throw UcxError.parseError("invalid UCX-Version: \(version)")
        }
        if major > UcxConstants.supportedUcxMajor {
            throw UcxError.invalidFormat("UCX-Version MAJOR \(major) > \(UcxConstants.supportedUcxMajor)")
        }
    }
}
