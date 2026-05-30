// =============================================================================
// Models.swift —— 数据模型（对齐 SDK-API.md §3）。
//
// 字段名按契约的 camelCase（Swift 习惯）；JSON 反序列化用 Codable，
// 通过 CodingKeys 把 JSON 的 snake_case / $schema 等映射到 Swift 字段。
//
// 设计原则：
//   - 解析永不失败于未知字段：解码用宽松策略，未知键忽略，缺失可选键 → nil。
//   - 每个结构带 `raw` 字段（原始 JSON 的字典表示），便于前向兼容未建模字段。
// =============================================================================

import Foundation

// MARK: - 通用：松散 JSON 值（用于 raw 与 KeyAccess.params 等）

/// 一个能表示任意 JSON 值的轻量枚举，仅用于 `raw` 透传，不参与业务逻辑。
public enum JSONValue: Codable, Equatable {
    case string(String)
    case number(Double)
    case bool(Bool)
    case object([String: JSONValue])
    case array([JSONValue])
    case null

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() {
            self = .null
        } else if let b = try? c.decode(Bool.self) {
            self = .bool(b)
        } else if let n = try? c.decode(Double.self) {
            self = .number(n)
        } else if let s = try? c.decode(String.self) {
            self = .string(s)
        } else if let a = try? c.decode([JSONValue].self) {
            self = .array(a)
        } else if let o = try? c.decode([String: JSONValue].self) {
            self = .object(o)
        } else {
            self = .null
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .string(let s): try c.encode(s)
        case .number(let n): try c.encode(n)
        case .bool(let b): try c.encode(b)
        case .object(let o): try c.encode(o)
        case .array(let a): try c.encode(a)
        case .null: try c.encodeNil()
        }
    }
}

// MARK: - Codex（metadata/codex.json）

/// 作品级元数据。对应 UCX-FORMAT §4.1。
public struct Codex: Equatable {
    /// = identifier.ucxId，形如 "urn:ucx:{uuidv4}"。便捷直达字段。
    public let ucxId: String
    public let title: Title
    public let creators: [Creator]      // ≥1
    public let language: String         // BCP-47
    public let series: Series?
    public let publisher: Publisher?
    public let genre: [String]?
    public let tags: [String]?
    public let status: String?
    public let wordCount: UInt64?
    public let description: TextPair?
    public let rights: Rights?
    public let dates: Dates?
    public let cover: String?
    public let rating: Rating?
    public let fileVersion: FileVersion?
    public let identifier: Identifier
    /// = codex.json 的 "version" 字段（schema 版本）。
    public let schemaVersion: String
    /// 原始 JSON 字典，前向兼容。
    public let raw: [String: JSONValue]
}

public struct Title: Codable, Equatable {
    public let main: String
    public let subtitle: String?
    public let original: String?
    public let short: String?
}

public struct Creator: Codable, Equatable {
    public let name: String
    public let role: String
    public let signatureRef: String?
    enum CodingKeys: String, CodingKey {
        case name, role
        case signatureRef = "signature_ref"
    }
}

public struct Identifier: Codable, Equatable {
    public let ucxId: String
    public let isbn: String?
    public let issn: String?
    public let doi: String?
    public let custom: [String: String]?
    enum CodingKeys: String, CodingKey {
        case ucxId = "ucx_id"
        case isbn, issn, doi, custom
    }
}

public struct Series: Codable, Equatable {
    public let name: String
    public let index: UInt32?
    public let total: UInt32?
}

public struct Publisher: Codable, Equatable {
    public let name: String
    public let imprint: String?
    public let signatureRef: String?
    enum CodingKeys: String, CodingKey {
        case name, imprint
        case signatureRef = "signature_ref"
    }
}

public struct TextPair: Codable, Equatable {
    public let short: String?
    public let long: String?
}

public struct Rights: Codable, Equatable {
    public let statement: String?
    public let license: String?
}

public struct Dates: Codable, Equatable {
    public let created: String?
    public let published: String?
    public let modified: String?
}

public struct Rating: Codable, Equatable {
    public let system: String
    public let value: String
}

public struct FileVersion: Codable, Equatable {
    public let version: String?
    public let revision: UInt64?
    public let releasedAt: String?
    public let changelog: String?
    enum CodingKeys: String, CodingKey {
        case version, revision, changelog
        case releasedAt = "released_at"
    }
}

// MARK: - Structure（content/struct.json）

/// 内容树（目录结构）。对应 UCX-FORMAT §4.2。
public struct Structure: Equatable {
    /// = struct.json 的 "version" 字段。
    public let schemaVersion: String
    public let nodes: [StructureNode]
    public let raw: [String: JSONValue]
}

/// 递归结构节点：leaf 有 file 无 children；container 有 children 无 file。
public struct StructureNode: Codable, Equatable {
    public let title: String              // 唯一必填
    public let file: String?              // 相对 content/ 的路径
    public let children: [StructureNode]?
    public let type: String?              // JSON key "type"（Rust 中是 node_type）
    public let id: String?
    public let name: String?
    public let style: String?
    public let encryption: EncryptionInfo?

    enum CodingKeys: String, CodingKey {
        case title, file, children, type, id, name, style, encryption
    }
}

/// struct.json 中 leaf 节点上的加密描述（仅说明“如何取密钥”，非 UCXE 容器本身）。
public struct EncryptionInfo: Codable, Equatable {
    public let algorithm: String          // "AES-256-GCM" | "AES-256-CBC" | "ChaCha20-Poly1305"
    public let keyAccess: [KeyAccess]
    enum CodingKeys: String, CodingKey {
        case algorithm
        case keyAccess = "key_access"
    }
}

/// 取密钥方式（method + 方法相关可选字段）。
public struct KeyAccess: Codable, Equatable {
    public let method: String             // direct | message | url | service | extension
    public let key: String?               // direct: base64
    public let iv: String?                // direct: base64
    public let text: String?              // message
    public let url: String?               // url
    public let authType: String?          // url: none|login|token|oauth|certificate
    public let provider: String?          // service
    public let serviceType: String?       // service: purchase_verify|...
    public let ext: String?               // extension
    public let params: [String: String]?

    enum CodingKeys: String, CodingKey {
        case method, key, iv, text, url, provider, params, ext
        case authType = "auth_type"
        case serviceType = "service_type"
    }
}

// MARK: - Chapter（chapters() 扁平化结果）

/// 扁平化后的叶子章节。对应 SDK-API.md §3 Chapter。
public struct Chapter: Equatable {
    public let title: String
    /// 相对 content/，如 "chapter-001.md"。
    public let file: String
    /// 归档内绝对路径 "content/{file}"。
    public let path: String
}

// MARK: - Manifest（META-INF/MANIFEST.MF）

/// 文件哈希清单。对应 UCX-FORMAT §3。
public struct Manifest: Equatable {
    public let manifestVersion: String    // "1.0"
    public let ucxVersion: String         // "1.0"
    public let createdBy: String?
    public let hashAlgorithm: String      // "BLAKE3"|"SHA256"|"SHA512"
    public let entries: [ManifestEntry]
}

/// 单条清单记录。
public struct ManifestEntry: Equatable {
    public let name: String               // 归档相对路径
    public let size: UInt64               // 存储（密文，如加密）字节数
    /// Base64-standard(padded) 的原始哈希（NOT hex）。
    public let digest: String
    public let encrypted: Bool            // 默认 false
    public let originalSize: UInt64?      // 仅加密条目
}

// MARK: - 完整性结果

public struct IntegrityResult: Equatable {
    /// 所有条目均通过。
    public let valid: Bool
    public let entries: [IntegrityEntry]
}

public struct IntegrityEntry: Equatable {
    public let name: String
    public let expected: String
    public let actual: String
    public let valid: Bool
}

// MARK: - 签名结果

/// 签名总体状态（对齐 UCX-FORMAT §6 状态表 / SDK-API.md §3）。
public enum SignatureStatus: String, Equatable {
    case unsigned = "UNSIGNED"
    case verified = "VERIFIED"
    case validWithWarnings = "VALID_WITH_WARNINGS"
    case invalid = "INVALID"
}

public struct SignatureResult: Equatable {
    public let status: SignatureStatus
    public let layer1Present: Bool
    public let layer1Valid: Bool
    public let layer2Present: Bool
    public let layer2Valid: Bool
    public let signers: [Signer]
}

public struct Signer: Equatable {
    /// 来自 META-INF/signatures/{SIGNER}.SF 的文件名 stem。
    public let signerId: String
    public let subjectCn: String?
    /// lowercase-hex BLAKE3(cert_der)，64 hex。
    public let fingerprint: String?
    /// "self-signed" | "ca-issued"。
    public let certType: String?
    public let layer1Valid: Bool
    public let layer2Valid: Bool
}

// MARK: - 能力声明

/// SDK 能力矩阵（对齐 SDK-API.md §7）。
public struct Capabilities: Equatable {
    public let parse: Bool                 // 恒 true
    public let integrity: Bool             // BLAKE3 可用
    public let verifySignatures: Bool
    public let decryptDirectKey: Bool
    public let decryptPassphrase: Bool
    public let algorithms: [String]        // 实际支持的算法子集
    public let kdfs: [String]              // 如 ["argon2id","pbkdf2"]
}
