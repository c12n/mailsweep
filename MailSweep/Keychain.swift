import Foundation
import Security

/// Minimal Keychain wrapper. All secrets (OAuth tokens, app passwords,
/// client IDs) live here and nowhere else.
enum Keychain {
    private static let service = "com.c12n.mailsweep"

    static func set(_ value: String, for key: String) {
        let data = Data(value.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key
        ]
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        SecItemAdd(add as CFDictionary, nil)
    }

    static func get(_ key: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func delete(_ key: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key
        ]
        SecItemDelete(query as CFDictionary)
    }

    // Well-known keys
    static let googleClientID = "google.clientID"
    static let microsoftClientID = "microsoft.clientID"

    static func tokensKey(accountID: UUID) -> String { "tokens.\(accountID.uuidString)" }
    static func appPasswordKey(accountID: UUID) -> String { "appPassword.\(accountID.uuidString)" }
}

struct OAuthTokens: Codable {
    var accessToken: String
    var refreshToken: String?
    var expiresAt: Date

    var isExpired: Bool { Date() >= expiresAt.addingTimeInterval(-60) }

    func save(accountID: UUID) {
        if let data = try? JSONEncoder().encode(self),
           let text = String(data: data, encoding: .utf8) {
            Keychain.set(text, for: Keychain.tokensKey(accountID: accountID))
        }
    }

    static func load(accountID: UUID) -> OAuthTokens? {
        guard let text = Keychain.get(Keychain.tokensKey(accountID: accountID)),
              let data = text.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(OAuthTokens.self, from: data)
    }

    static func delete(accountID: UUID) {
        Keychain.delete(Keychain.tokensKey(accountID: accountID))
    }
}
