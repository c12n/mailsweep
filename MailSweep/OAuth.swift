import Foundation
import AuthenticationServices
import CryptoKit
import UIKit

/// OAuth 2.0 + PKCE through the provider's own official sign-in page.
/// The user types email + password + any authenticator code on Google's or
/// Microsoft's page. MailSweep never sees or stores the password, only the
/// resulting tokens (in Keychain).
enum OAuthProvider {
    case google
    case microsoft

    var authURL: String {
        switch self {
        case .google: return "https://accounts.google.com/o/oauth2/v2/auth"
        case .microsoft: return "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
        }
    }

    var tokenURL: String {
        switch self {
        case .google: return "https://oauth2.googleapis.com/token"
        case .microsoft: return "https://login.microsoftonline.com/common/oauth2/v2.0/token"
        }
    }

    var scope: String {
        switch self {
        case .google:
            return "https://www.googleapis.com/auth/gmail.modify openid email profile"
        case .microsoft:
            return "openid profile email offline_access User.Read Mail.ReadWrite"
        }
    }

    func clientID() -> String? {
        switch self {
        case .google:
            let value = Keychain.get(Keychain.googleClientID)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            return (value?.isEmpty == false) ? value : nil
        case .microsoft:
            let value = Keychain.get(Keychain.microsoftClientID)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            return (value?.isEmpty == false) ? value : nil
        }
    }

    /// Redirect URI registered for this app.
    /// Google iOS clients use the reversed client ID as the scheme.
    /// Microsoft uses the standard msauth scheme for the bundle ID.
    func redirectURI(clientID: String) -> String {
        switch self {
        case .google:
            let reversed = clientID
                .replacingOccurrences(of: ".apps.googleusercontent.com", with: "")
            return "com.googleusercontent.apps.\(reversed):/oauth2redirect"
        case .microsoft:
            return "msauth.com.c12n.mailsweep://auth"
        }
    }

    func callbackScheme(clientID: String) -> String {
        switch self {
        case .google:
            let reversed = clientID
                .replacingOccurrences(of: ".apps.googleusercontent.com", with: "")
            return "com.googleusercontent.apps.\(reversed)"
        case .microsoft:
            return "msauth.com.c12n.mailsweep"
        }
    }
}

@MainActor
final class OAuthSession: NSObject, ASWebAuthenticationPresentationContextProviding {
    private var session: ASWebAuthenticationSession?

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        for scene in scenes {
            if let window = scene.windows.first(where: { $0.isKeyWindow }) {
                return window
            }
        }
        return scenes.first?.windows.first ?? ASPresentationAnchor()
    }

    /// Opens the provider sign-in page and returns fresh tokens.
    func signIn(provider: OAuthProvider) async throws -> OAuthTokens {
        guard let clientID = provider.clientID() else {
            throw MailSweepError.notConfigured(
                "One-time setup needed first: add your \(provider == .google ? "Google" : "Microsoft") client ID in Settings, Advanced setup. The guide there walks you through it once, then sign-in is just email and password.")
        }

        let verifier = Self.randomURLSafeString(length: 64)
        let challenge = Self.codeChallenge(for: verifier)
        let state = Self.randomURLSafeString(length: 24)
        let redirectURI = provider.redirectURI(clientID: clientID)

        var components = URLComponents(string: provider.authURL)!
        var items: [URLQueryItem] = [
            URLQueryItem(name: "client_id", value: clientID),
            URLQueryItem(name: "redirect_uri", value: redirectURI),
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "scope", value: provider.scope),
            URLQueryItem(name: "code_challenge", value: challenge),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
            URLQueryItem(name: "state", value: state)
        ]
        if provider == .google {
            items.append(URLQueryItem(name: "access_type", value: "offline"))
            items.append(URLQueryItem(name: "prompt", value: "consent select_account"))
        } else {
            items.append(URLQueryItem(name: "prompt", value: "select_account"))
        }
        components.queryItems = items
        guard let authURL = components.url else {
            throw MailSweepError.message("Could not build the sign-in URL.")
        }

        let callbackURL: URL = try await withCheckedThrowingContinuation { continuation in
            let session = ASWebAuthenticationSession(
                url: authURL,
                callbackURLScheme: provider.callbackScheme(clientID: clientID)
            ) { url, error in
                if let url = url {
                    continuation.resume(returning: url)
                } else if let error = error as? ASWebAuthenticationSessionError,
                          error.code == .canceledLogin {
                    continuation.resume(throwing: MailSweepError.message("Sign-in was cancelled."))
                } else {
                    continuation.resume(throwing: MailSweepError.authFailed(
                        error?.localizedDescription ?? "Sign-in failed."))
                }
            }
            session.presentationContextProvider = self
            session.prefersEphemeralWebBrowserSession = false
            self.session = session
            if !session.start() {
                continuation.resume(throwing: MailSweepError.message("Could not open the sign-in page."))
            }
        }

        let callbackItems = URLComponents(url: callbackURL, resolvingAgainstBaseURL: false)?.queryItems ?? []
        if let returnedState = callbackItems.first(where: { $0.name == "state" })?.value,
           returnedState != state {
            throw MailSweepError.authFailed("Sign-in state mismatch. Please try again.")
        }
        if let errorValue = callbackItems.first(where: { $0.name == "error" })?.value {
            throw MailSweepError.authFailed("Sign-in error: \(errorValue)")
        }
        guard let code = callbackItems.first(where: { $0.name == "code" })?.value else {
            throw MailSweepError.authFailed("No authorization code came back from sign-in.")
        }

        return try await Self.exchangeCode(
            provider: provider, clientID: clientID, code: code,
            verifier: verifier, redirectURI: redirectURI)
    }

    static func exchangeCode(provider: OAuthProvider, clientID: String, code: String,
                             verifier: String, redirectURI: String) async throws -> OAuthTokens {
        let body: [String: String] = [
            "client_id": clientID,
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": redirectURI,
            "grant_type": "authorization_code"
        ]
        return try await tokenRequest(provider: provider, body: body, previousRefresh: nil)
    }

    static func refresh(provider: OAuthProvider, tokens: OAuthTokens) async throws -> OAuthTokens {
        guard let clientID = provider.clientID() else {
            throw MailSweepError.notConfigured("Client ID missing in Settings, Advanced setup.")
        }
        guard let refreshToken = tokens.refreshToken else {
            throw MailSweepError.authFailed("Session expired. Please sign in again.")
        }
        let body: [String: String] = [
            "client_id": clientID,
            "refresh_token": refreshToken,
            "grant_type": "refresh_token",
            "scope": provider.scope
        ]
        return try await tokenRequest(provider: provider, body: body, previousRefresh: refreshToken)
    }

    /// Returns a valid access token, refreshing and persisting when needed.
    static func validAccessToken(provider: OAuthProvider, accountID: UUID) async throws -> String {
        guard var tokens = OAuthTokens.load(accountID: accountID) else {
            throw MailSweepError.authFailed("Not signed in. Remove the account and sign in again.")
        }
        if tokens.isExpired {
            tokens = try await refresh(provider: provider, tokens: tokens)
            tokens.save(accountID: accountID)
        }
        return tokens.accessToken
    }

    private static func tokenRequest(provider: OAuthProvider, body: [String: String],
                                     previousRefresh: String?) async throws -> OAuthTokens {
        guard let url = URL(string: provider.tokenURL) else {
            throw MailSweepError.message("Bad token URL.")
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = body
            .map { "\(formEncode($0.key))=\(formEncode($0.value))" }
            .joined(separator: "&")
            .data(using: .utf8)

        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw MailSweepError.network("No response from the sign-in service.")
        }
        guard (200..<300).contains(http.statusCode) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw MailSweepError.authFailed("Token request failed (\(http.statusCode)). \(text.prefix(200))")
        }
        struct TokenResponse: Decodable {
            var access_token: String
            var refresh_token: String?
            var expires_in: Double?
        }
        let decoded = try JSONDecoder().decode(TokenResponse.self, from: data)
        return OAuthTokens(
            accessToken: decoded.access_token,
            refreshToken: decoded.refresh_token ?? previousRefresh,
            expiresAt: Date().addingTimeInterval(decoded.expires_in ?? 3600))
    }

    static func formEncode(_ value: String) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        return value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
    }

    static func randomURLSafeString(length: Int) -> String {
        let chars = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        var result = ""
        var generator = SystemRandomNumberGenerator()
        for _ in 0..<length {
            result.append(chars[Int.random(in: 0..<chars.count, using: &generator)])
        }
        return result
    }

    static func codeChallenge(for verifier: String) -> String {
        let digest = SHA256.hash(data: Data(verifier.utf8))
        return Data(digest).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
