import Foundation
import Security

/// Minimal Keychain wrapper. All secrets (OAuth tokens, app passwords,
/// client IDs) live here and nowhere else.
///
/// Writes update in place (SecItemUpdate, add only when missing) so a
/// failed write can never delete the previously stored value first.
/// That matters for rotated refresh tokens: losing one can revoke the
/// whole token family. Items use AfterFirstUnlockThisDeviceOnly, so
/// they never leave this device in a backup.
enum Keychain {
    private static let service = "com.c12n.mailsweep"

    enum GetResult {
        case found(String)
        case missing
        /// Keychain exists but could not be read right now, usually
        /// because the device is locked. Distinct from "missing" so
        /// callers never tell the user to re-add an account that is
        /// actually still there.
        case unavailable(OSStatus)
    }

    @discardableResult
    static func set(_ value: String, for key: String) -> Bool {
        let data = Data(value.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key
        ]
        let update: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String:
                kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary,
                                         update as CFDictionary)
        if updateStatus == errSecSuccess { return true }
        guard updateStatus == errSecItemNotFound else { return false }

        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] =
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
    }

    static func getResult(_ key: String) -> GetResult {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let data = item as? Data,
                  let text = String(data: data, encoding: .utf8) else {
                return .unavailable(status)
            }
            return .found(text)
        case errSecItemNotFound:
            return .missing
        default:
            // errSecInteractionNotAllowed (device locked) and friends.
            return .unavailable(status)
        }
    }

    static func get(_ key: String) -> String? {
        if case .found(let value) = getResult(key) { return value }
        return nil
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
    /// Scopes the provider actually granted, when it reports them.
    /// Optional for backward compatibility with 1.0.0 stored tokens.
    var grantedScopes: String?

    var isExpired: Bool { Date() >= expiresAt.addingTimeInterval(-60) }

    @discardableResult
    func save(accountID: UUID) -> Bool {
        guard let data = try? JSONEncoder().encode(self),
              let text = String(data: data, encoding: .utf8) else { return false }
        return Keychain.set(text, for: Keychain.tokensKey(accountID: accountID))
    }

    enum LoadResult {
        case found(OAuthTokens)
        case missing
        case keychainUnavailable
    }

    static func loadResult(accountID: UUID) -> LoadResult {
        switch Keychain.getResult(Keychain.tokensKey(accountID: accountID)) {
        case .found(let text):
            guard let data = text.data(using: .utf8),
                  let tokens = try? JSONDecoder().decode(OAuthTokens.self, from: data)
            else { return .missing }
            return .found(tokens)
        case .missing:
            return .missing
        case .unavailable:
            return .keychainUnavailable
        }
    }

    static func load(accountID: UUID) -> OAuthTokens? {
        if case .found(let tokens) = loadResult(accountID: accountID) {
            return tokens
        }
        return nil
    }

    static func delete(accountID: UUID) {
        Keychain.delete(Keychain.tokensKey(accountID: accountID))
    }
}
