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
    private var signInInFlight = false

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
        // One sign-in at a time: overlapping calls would overwrite
        // self.session and can leak a continuation (permanent hang).
        guard !signInInFlight else {
            throw MailSweepError.message("Sign-in is already in progress.")
        }
        signInInFlight = true
        defer { signInInFlight = false }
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
            // Guarded: the completion handler and a failed start() must
            // never both resume the continuation (that crashes).
            let gate = ResumeGate()
            let session = ASWebAuthenticationSession(
                url: authURL,
                callbackURLScheme: provider.callbackScheme(clientID: clientID)
            ) { url, error in
                if let url = url {
                    gate.resume(continuation, returning: url)
                } else if let error = error as? ASWebAuthenticationSessionError,
                          error.code == .canceledLogin {
                    gate.resume(continuation, throwing:
                        MailSweepError.message("Sign-in was cancelled."))
                } else {
                    gate.resume(continuation, throwing: MailSweepError.authFailed(
                        error?.localizedDescription ?? "Sign-in failed."))
                }
            }
            session.presentationContextProvider = self
            session.prefersEphemeralWebBrowserSession = false
            self.session = session
            if !session.start() {
                gate.resume(continuation, throwing:
                    MailSweepError.message("Could not open the sign-in page."))
            }
        }

        let callbackItems = URLComponents(url: callbackURL, resolvingAgainstBaseURL: false)?.queryItems ?? []
        // State must come back and must match. A missing state is a
        // rejection, not a pass.
        guard let returnedState = callbackItems.first(where: { $0.name == "state" })?.value,
              returnedState == state else {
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
        var body: [String: String] = [
            "client_id": clientID,
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": redirectURI,
            "grant_type": "authorization_code"
        ]
        // Microsoft requires scope on the token exchange
        // (AADSTS90014 without it); Google takes the granted scope.
        if provider == .microsoft {
            body["scope"] = provider.scope
        }
        return try await tokenRequest(provider: provider, body: body, previousRefresh: nil)
    }

    static func refresh(provider: OAuthProvider, tokens: OAuthTokens) async throws -> OAuthTokens {
        guard let clientID = provider.clientID() else {
            throw MailSweepError.notConfigured("Client ID missing in Settings, Advanced setup.")
        }
        guard let refreshToken = tokens.refreshToken else {
            throw MailSweepError.authFailed("Session expired. Please sign in again.")
        }
        // No scope parameter on Google refresh: it rejects scope
        // changes on the refresh_token grant. Microsoft requires
        // scope to issue the access token.
        var body: [String: String] = [
            "client_id": clientID,
            "refresh_token": refreshToken,
            "grant_type": "refresh_token"
        ]
        if provider == .microsoft {
            body["scope"] = provider.scope
        }
        return try await tokenRequest(provider: provider, body: body, previousRefresh: refreshToken)
    }

    /// Returns a valid access token, refreshing and persisting when
    /// needed. Concurrent callers share one in-flight refresh: reusing
    /// a rotated Microsoft refresh token revokes the whole token
    /// family, so parallel refreshes must never happen.
    static func validAccessToken(provider: OAuthProvider, accountID: UUID,
                                 forceRefresh: Bool = false) async throws -> String {
        let tokens: OAuthTokens
        switch OAuthTokens.loadResult(accountID: accountID) {
        case .found(let loaded):
            tokens = loaded
        case .missing:
            throw MailSweepError.authFailed("Not signed in. Remove the account and sign in again.")
        case .keychainUnavailable:
            // Non-destructive: sign-in is saved, just unreadable
            // while locked. Must never delete a placeholder.
            throw MailSweepError.keychainUnavailable(
                "Keychain is locked. Unlock your iPhone and try again.")
        }
        if !forceRefresh && !tokens.isExpired {
            return tokens.accessToken
        }
        let refreshed = try await TokenRefresher.shared.refresh(
            provider: provider, accountID: accountID, tokens: tokens)
        return refreshed.accessToken
    }

    /// Runs an API operation with a valid token. On HTTP 401 (thrown as
    /// MailSweepError.unauthorized by the service layer) it refreshes
    /// once and retries the operation exactly once.
    static func withValidToken<T>(provider: OAuthProvider, accountID: UUID,
                                  _ operation: (String) async throws -> T) async throws -> T {
        let token = try await validAccessToken(provider: provider, accountID: accountID)
        do {
            return try await operation(token)
        } catch MailSweepError.unauthorized {
            let fresh = try await validAccessToken(
                provider: provider, accountID: accountID, forceRefresh: true)
            return try await operation(fresh)
        }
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

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await URLSession.shared.data(for: request)
        } catch let error as URLError {
            if error.code == .cancelled || Task.isCancelled {
                throw CancellationError()
            }
            throw MailSweepError.network(
                "Sign-in service connection problem: \(error.localizedDescription)")
        }
        guard let http = response as? HTTPURLResponse else {
            throw MailSweepError.network("No response from the sign-in service.")
        }
        guard (200..<300).contains(http.statusCode) else {
            struct TokenError: Decodable {
                var error: String?
                var error_description: String?
            }
            let parsed = try? JSONDecoder().decode(TokenError.self, from: data)
            if parsed?.error == "invalid_grant" {
                // Refresh token expired or revoked. For Google this is
                // commonly the 7-day expiry on OAuth apps still in
                // Testing mode. Plain explanation, route to sign-in.
                let detail = provider == .google
                    ? "Google sign-in expired. This happens after 7 days while your Google OAuth app is in Testing mode. Remove the account and sign in again, or publish the OAuth app to stop it expiring."
                    : "Microsoft sign-in expired or was revoked. Remove the account and sign in again."
                throw MailSweepError.reauthRequired(detail)
            }
            let text = String(data: data, encoding: .utf8) ?? ""
            // Transient failures must not be authFailed: callers
            // delete placeholders/tokens on authFailed, which
            // destroyed valid sign-ins on a 429/5xx blip. Only
            // explicit 400/401/403 credential refusals are auth.
            if http.statusCode == 429 {
                throw MailSweepError.rateLimited(
                    "Sign-in service rate limit reached. Wait a few minutes and run Clean again.")
            }
            if (500..<600).contains(http.statusCode) {
                throw MailSweepError.network(
                    "Sign-in service temporarily unavailable (error \(http.statusCode)). Run Clean again in a few minutes.")
            }
            if [400, 401, 403].contains(http.statusCode) {
                throw MailSweepError.authFailed(
                    "Token request failed (\(http.statusCode)). \(text.prefix(200))")
            }
            throw MailSweepError.network(
                "Token request failed (\(http.statusCode)). \(text.prefix(200))")
        }
        struct TokenResponse: Decodable {
            var access_token: String
            var refresh_token: String?
            var expires_in: Double?
            var scope: String?
        }
        let decoded: TokenResponse
        do {
            decoded = try JSONDecoder().decode(TokenResponse.self, from: data)
        } catch {
            throw MailSweepError.network(
                "Sign-in service sent an unreadable response. Run Clean again.")
        }
        // Verify mail access was actually granted. If the user unticked
        // it on the consent screen, fail here with a clear message
        // instead of mysterious API errors later. Some providers omit
        // scope on refresh; only judge when it is reported.
        if let granted = decoded.scope {
            let lowered = granted.lowercased()
            let hasMail = provider == .google
                ? (lowered.contains("gmail.modify") || lowered.contains("mail.google.com"))
                : lowered.contains("mail.readwrite")
            guard hasMail else {
                throw MailSweepError.authFailed(
                    "Mail access was not granted during sign-in. Sign in again and leave the mail permission ticked, otherwise MailSweep cannot clean anything.")
            }
        }
        return OAuthTokens(
            accessToken: decoded.access_token,
            refreshToken: decoded.refresh_token ?? previousRefresh,
            expiresAt: Date().addingTimeInterval(decoded.expires_in ?? 3600),
            grantedScopes: decoded.scope)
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


/// Shares one in-flight token refresh per account. See
/// OAuthSession.validAccessToken for why parallel refreshes are unsafe.
actor TokenRefresher {
    static let shared = TokenRefresher()
    private var inFlight: [UUID: Task<OAuthTokens, Error>] = [:]

    func refresh(provider: OAuthProvider, accountID: UUID,
                 tokens: OAuthTokens) async throws -> OAuthTokens {
        if let existing = inFlight[accountID] {
            return try await existing.value
        }
        let task = Task<OAuthTokens, Error> {
            do {
                let refreshed = try await OAuthSession.refresh(
                    provider: provider, tokens: tokens)
                // Persist before anyone uses the new token. If the
                // Keychain write fails, the stored (rotated-away)
                // refresh token would be reused next time, so surface
                // the failure instead of pretending all is well.
                guard refreshed.save(accountID: accountID) else {
                    throw MailSweepError.keychainUnavailable(
                        "Could not save the refreshed sign-in to Keychain. Unlock your iPhone and try again.")
                }
                return refreshed
            } catch let error as MailSweepError {
                if case .reauthRequired = error {
                    // Dead refresh token: clear it so the next attempt
                    // goes straight to sign-in guidance.
                    OAuthTokens.delete(accountID: accountID)
                }
                throw error
            }
        }
        inFlight[accountID] = task
        do {
            let result = try await task.value
            inFlight[accountID] = nil
            return result
        } catch {
            inFlight[accountID] = nil
            throw error
        }
    }
}
