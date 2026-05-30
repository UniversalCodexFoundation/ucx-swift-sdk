// =============================================================================
// JSONParsing.swift —— 把 codex.json / struct.json 字节解析为 Codex / Structure。
//
// 策略：先用 Codable 解码强类型字段；同时用 JSONSerialization 抓一份字典作为 `raw`。
// 解码失败 → 抛 UcxError.parseError；未知字段被 Codable 自动忽略（宽松反序列化）。
// =============================================================================

import Foundation

enum JSONParsing {
    /// 共享的 JSONDecoder。Swift 的 Codable 默认忽略未知键，满足“未知字段忽略”。
    static let decoder = JSONDecoder()

    /// 解析 metadata/codex.json 字节为 Codex。
    static func parseCodex(_ data: Data) throws -> Codex {
        // 内部 Codable 镜像（含 snake_case 映射），仅供本函数解码使用。
        struct CodexRaw: Decodable {
            let version: String
            let identifier: Identifier
            let title: Title
            let series: Series?
            let creators: [Creator]
            let publisher: Publisher?
            let language: String
            let genre: [String]?
            let tags: [String]?
            let status: String?
            let wordCount: UInt64?
            let description: TextPair?
            let rights: Rights?
            let dates: Dates?
            let cover: String?
            let rating: Rating?
            let fileVersion: FileVersion?
            enum CodingKeys: String, CodingKey {
                case version, identifier, title, series, creators, publisher
                case language, genre, tags, status, description, rights, dates
                case cover, rating
                case wordCount = "word_count"
                case fileVersion = "file_version"
            }
        }

        let raw = try decodeRawObject(data)
        do {
            let c = try decoder.decode(CodexRaw.self, from: data)
            return Codex(
                ucxId: c.identifier.ucxId,
                title: c.title,
                creators: c.creators,
                language: c.language,
                series: c.series,
                publisher: c.publisher,
                genre: c.genre,
                tags: c.tags,
                status: c.status,
                wordCount: c.wordCount,
                description: c.description,
                rights: c.rights,
                dates: c.dates,
                cover: c.cover,
                rating: c.rating,
                fileVersion: c.fileVersion,
                identifier: c.identifier,
                schemaVersion: c.version,
                raw: raw
            )
        } catch {
            throw UcxError.parseError("codex.json: \(error)")
        }
    }

    /// 解析 content/struct.json 字节为 Structure。
    static func parseStructure(_ data: Data) throws -> Structure {
        struct StructRaw: Decodable {
            let version: String
            let structure: [StructureNode]
        }
        let raw = try decodeRawObject(data)
        do {
            let s = try decoder.decode(StructRaw.self, from: data)
            return Structure(schemaVersion: s.version, nodes: s.structure, raw: raw)
        } catch {
            throw UcxError.parseError("struct.json: \(error)")
        }
    }

    /// 用 JSONSerialization 把字节读成 [String: JSONValue] 形式的 raw 字典。
    private static func decodeRawObject(_ data: Data) throws -> [String: JSONValue] {
        do {
            let obj = try JSONDecoder().decode([String: JSONValue].self, from: data)
            return obj
        } catch {
            throw UcxError.parseError("invalid JSON object: \(error)")
        }
    }
}
