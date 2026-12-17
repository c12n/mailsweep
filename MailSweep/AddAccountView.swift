import SwiftUI

struct AddAccountView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) var dismiss

    // Simulator proof hooks: -addAccountOutlook / -addAccountICloud pick
    // the provider; -setupGoogle / -setupMicrosoft open the one-time
    // setup sheet exactly as tapping Sign in with no client ID does.
    @State private var provider: Provider =
        ProcessInfo.processInfo.arguments.contains("-addAccountOutlook") ||
        ProcessInfo.processInfo.arguments.contains("-setupMicrosoft")
        ? .outlook
        : (ProcessInfo.processInfo.arguments.contains("-addAccountICloud")
           ? .icloud : .gmail)
    @State private var email = ""
    @State private var appPassword = ""
    @State private var isWorking = false
    @State private var errorMessage: String?
    @State private var setupProvider: Provider?
    @State private var pendingSignInProvider: Provider?

    var body: some View {
        NavigationStack {
            ZStack {
                AppBackground()
                ScrollView {
                    VStack(spacing: 18) {
                        providerPicker
                        if provider == .gmail {
                            gmailSection
                        } else if provider == .outlook {
                            outlookSection
                        } else {
                            icloudSection
                        }
                        if let errorMessage = errorMessage {
                            Text(errorMessage)
                                .font(.subheadline)
                                .foregroundStyle(.red)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(14)
                                .glassCard(cornerRadius: 14)
                        }
                    }
                    .padding(18)
                }
            }
            .sheet(item: $setupProvider, onDismiss: {
                // Start OAuth only after the sheet has fully dismissed:
                // ASWebAuthenticationSession.start() racing the dismissal
                // animation can fail to present.
                if let pending = pendingSignInProvider {
                    pendingSignInProvider = nil
                    // Mark working BEFORE the dismissal wait so a
                    // second tap cannot launch a concurrent sign-in.
                    isWorking = true
                    Task {
                        // Let the dismissal animation finish.
                        try? await Task.sleep(nanoseconds: 350_000_000)
                        await connect {
                            try await state.connectOAuth(provider: pending)
                        }
                    }
                }
            }) { setup in
                AdvancedSetupSheet(provider: setup) {
                    // Client ID saved: sign-in continues from onDismiss.
                    pendingSignInProvider = setup
                }
            }
            .onAppear {
                // Simulator proof hooks, delayed so the sheet presents
                // after this view is on screen (same as a real tap).
                let arguments = ProcessInfo.processInfo.arguments
                let hook: Provider? = arguments.contains("-setupGoogle")
                    ? .gmail
                    : (arguments.contains("-setupMicrosoft") ? .outlook : nil)
                if let hook = hook {
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) {
                        setupProvider = hook
                    }
                }
            }
            .navigationTitle("Add Account")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
            }
        }
    }

    private var providerPicker: some View {
        HStack(spacing: 10) {
            ForEach([Provider.gmail, .outlook, .icloud], id: \.self) { option in
                Button {
                    provider = option
                    errorMessage = nil
                } label: {
                    VStack(spacing: 8) {
                        ProviderIcon(provider: option, size: 46)
                        Text(option.title)
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.white)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 14)
                    .background(
                        provider == option
                            ? Color.cyan.opacity(0.28)
                            : Color.white.opacity(0.06),
                        in: RoundedRectangle(cornerRadius: 18))
                    .overlay(
                        RoundedRectangle(cornerRadius: 18)
                            .strokeBorder(provider == option ? Color.cyan : Color.white.opacity(0.12),
                                          lineWidth: provider == option ? 2 : 1))
                }
                .buttonStyle(.plain)
            }
        }
    }

    // MARK: - Gmail

    private var gmailSection: some View {
        VStack(spacing: 14) {
            signInCard(
                title: "Sign in with Google",
                detail: "Opens Google's own sign-in page. Enter your email, " +
                        "password and any Google Authenticator code there. " +
                        "MailSweep never sees your password.",
                buttonTitle: "Sign in with Google",
                tint: .red
            ) {
                await signIn(provider: .gmail)
            }

            alternativeDivider

            appPasswordCard(
                title: "Or use a Gmail app password",
                detail: "No browser sign-in. Generate an app password in your " +
                        "Google Account under Security, then App passwords " +
                        "(needs 2-Step Verification). It is not your account " +
                        "password, and you can revoke it any time.",
                emailPlaceholder: "you@gmail.com"
            ) {
                await connect {
                    try await state.connectIMAP(provider: .gmail,
                                                email: email,
                                                appPassword: appPassword)
                }
            }
        }
    }

    // MARK: - Outlook

    private var outlookSection: some View {
        VStack(spacing: 14) {
            signInCard(
                title: "Sign in with Microsoft",
                detail: "Opens Microsoft's own sign-in page. Enter your email, " +
                        "password and any Microsoft Authenticator prompt there. " +
                        "MailSweep never sees your password.",
                buttonTitle: "Sign in with Microsoft",
                tint: .blue
            ) {
                await signIn(provider: .outlook)
            }

            HStack(alignment: .top, spacing: 10) {
                Image(systemName: "info.circle.fill")
                    .foregroundStyle(.cyan)
                Text("Outlook has no app-password option. Microsoft turned off " +
                     "password sign-in for mail apps, so the Microsoft sign-in " +
                     "page above is the only way in. It is also the safest.")
                    .font(.subheadline)
                    .foregroundStyle(.white.opacity(0.8))
                Spacer()
            }
            .padding(16)
            .glassCard()
        }
    }

    // MARK: - iCloud

    private var icloudSection: some View {
        VStack(spacing: 14) {
            appPasswordCard(
                title: "Connect iCloud Mail",
                detail: "Apple does not offer a sign-in page for mail apps, so " +
                        "iCloud uses an app-specific password. Generate one at " +
                        "account.apple.com under Sign-In and Security, then " +
                        "App-Specific Passwords. It is not your Apple Account " +
                        "password, and you can revoke it any time. The password " +
                        "is stored only in this iPhone's Keychain.",
                emailPlaceholder: "you@icloud.com"
            ) {
                await connect {
                    try await state.connectIMAP(provider: .icloud,
                                                email: email,
                                                appPassword: appPassword)
                }
            }
        }
    }

    // MARK: - Pieces

    private func signInCard(title: String, detail: String, buttonTitle: String,
                            tint: Color,
                            action: @escaping () async -> Void) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title)
                .font(.headline)
                .foregroundStyle(.white)
            Text(detail)
                .font(.subheadline)
                .foregroundStyle(.white.opacity(0.75))
            Button {
                Task { await action() }
            } label: {
                HStack {
                    if isWorking {
                        ProgressView().tint(.white)
                    }
                    Text(buttonTitle)
                        .font(.headline)
                }
                .foregroundStyle(.white)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 15)
                .background(tint.gradient, in: RoundedRectangle(cornerRadius: 16))
            }
            .disabled(isWorking)
        }
        .padding(18)
        .glassCard()
    }

    private func appPasswordCard(title: String, detail: String,
                                 emailPlaceholder: String,
                                 action: @escaping () async -> Void) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title)
                .font(.headline)
                .foregroundStyle(.white)
            Text(detail)
                .font(.subheadline)
                .foregroundStyle(.white.opacity(0.75))
            TextField(emailPlaceholder, text: $email)
                .textContentType(.emailAddress)
                .keyboardType(.emailAddress)
                .autocapitalization(.none)
                .autocorrectionDisabled()
                .padding(13)
                .background(Color.white.opacity(0.09),
                            in: RoundedRectangle(cornerRadius: 12))
                .foregroundStyle(.white)
            SecureField("App password", text: $appPassword)
                .autocapitalization(.none)
                .autocorrectionDisabled()
                .padding(13)
                .background(Color.white.opacity(0.09),
                            in: RoundedRectangle(cornerRadius: 12))
                .foregroundStyle(.white)
            Button {
                if email.trimmingCharacters(in: .whitespaces).isEmpty ||
                    appPassword.isEmpty {
                    errorMessage = "Enter your email address and an app " +
                        "password first. The steps above explain where to " +
                        "generate the app password."
                } else {
                    Task { await action() }
                }
            } label: {
                HStack {
                    if isWorking {
                        ProgressView().tint(.white)
                    }
                    Text("Connect")
                        .font(.headline)
                }
                .foregroundStyle(.white)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 15)
                .background(
                    LinearGradient(colors: [.cyan, .teal],
                                   startPoint: .leading, endPoint: .trailing),
                    in: RoundedRectangle(cornerRadius: 16))
            }
            .disabled(isWorking)
            .opacity(email.isEmpty || appPassword.isEmpty ? 0.55 : 1)
        }
        .padding(18)
        .glassCard()
    }

    private var alternativeDivider: some View {
        HStack(spacing: 12) {
            Rectangle().fill(Color.white.opacity(0.18)).frame(height: 1)
            Text("alternative")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.white.opacity(0.6))
            Rectangle().fill(Color.white.opacity(0.18)).frame(height: 1)
        }
    }

    /// Sign-in must never silently do nothing. With no client ID yet,
    /// the tap opens the one-time setup sheet directly; saving there
    /// continues into the provider sign-in page.
    private func signIn(provider: Provider) async {
        let oauthProvider: OAuthProvider = provider == .gmail ? .google : .microsoft
        if oauthProvider.clientID() == nil {
            errorMessage = nil
            setupProvider = provider
            return
        }
        await connect { try await state.connectOAuth(provider: provider) }
    }

    private func connect(_ work: () async throws -> Void) async {
        isWorking = true
        errorMessage = nil
        defer { isWorking = false }
        do {
            try await work()
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}


extension Provider: Identifiable {
    public var id: String { rawValue }
}
