import SwiftUI

struct SettingsView: View {
    @EnvironmentObject var state: AppState
    @State private var newAllowlistDomain = ""
    @State private var googleClientID = Keychain.get(Keychain.googleClientID) ?? ""
    @State private var microsoftClientID = Keychain.get(Keychain.microsoftClientID) ?? ""
    @State private var savedNote: String?
    @State private var savedNoteIsError = false

    var body: some View {
        NavigationStack {
            ZStack {
                AppBackground()
                ScrollView {
                    VStack(spacing: 16) {
                        scanWindowCard
                        demoCard
                        allowlistCard
                        advancedSetupCard
                        aboutCard
                    }
                    .padding(18)
                }
            }
            .navigationTitle("Settings")
        }
    }

    private var scanWindowCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            sectionTitle("Scan window", icon: "calendar")
            Text("How far back each clean looks in Inbox and Spam or Junk.")
                .font(.subheadline)
                .foregroundStyle(.white.opacity(0.75))
            Picker("Scan window", selection: $state.scanDays) {
                Text("1 day").tag(1)
                Text("7 days").tag(7)
                Text("30 days").tag(30)
                Text("90 days").tag(90)
            }
            .pickerStyle(.segmented)
        }
        .padding(18)
        .glassCard()
    }

    private var demoCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            sectionTitle("Demo Mode", icon: "sparkles")
            Text("Sample Gmail, Outlook and iCloud mailboxes with realistic " +
                 "scam and legitimate mail, so you can try the Clean button " +
                 "without linking a real account.")
                .font(.subheadline)
                .foregroundStyle(.white.opacity(0.75))
            Toggle("Demo accounts", isOn: Binding(
                get: { state.demoModeOn },
                set: { on in
                    if on { state.enableDemoMode() } else { state.disableDemoMode() }
                }))
                .foregroundStyle(.white)
                .tint(.purple)
        }
        .padding(18)
        .glassCard()
    }

    private var allowlistCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            sectionTitle("Never trash these senders", icon: "shield.fill")
            Text("Mail from these domains is left alone, even in Spam " +
                 "or Junk. An exact address (name@example.com) is " +
                 "always left alone, on any domain. Forwarded Hide My " +
                 "Email mail (icloud.com, me.com, mac.com) is still " +
                 "checked, because it carries the original sender.")
                .font(.subheadline)
                .foregroundStyle(.white.opacity(0.75))
            HStack(spacing: 10) {
                TextField("example.com or name@example.com", text: $newAllowlistDomain)
                    .autocapitalization(.none)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .padding(11)
                    .background(Color.white.opacity(0.09),
                                in: RoundedRectangle(cornerRadius: 11))
                    .foregroundStyle(.white)
                Button("Add") {
                    let domain = newAllowlistDomain
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                        .lowercased()
                    if domain.contains("."), !state.allowlist.contains(domain) {
                        state.allowlist.append(domain)
                        state.allowlist.sort()
                    }
                    newAllowlistDomain = ""
                }
                .buttonStyle(.borderedProminent)
                .tint(.cyan)
            }
            ForEach(state.allowlist, id: \.self) { domain in
                HStack {
                    Text(domain)
                        .font(.subheadline)
                        .foregroundStyle(.white)
                    Spacer()
                    Button {
                        state.allowlist.removeAll { $0 == domain }
                    } label: {
                        Image(systemName: "minus.circle.fill")
                            .foregroundStyle(.red.opacity(0.85))
                    }
                }
                .padding(.vertical, 2)
            }
            Button("Reset to defaults") {
                state.resetAllowlist()
            }
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(.cyan)
        }
        .padding(18)
        .glassCard()
    }

    /// One-time technical setup. Everyday sign-in never needs this screen:
    /// it is only where the app's own Google/Microsoft registrations live.
    private var advancedSetupCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            sectionTitle("Advanced setup (one time)", icon: "wrench.and.screwdriver.fill")
            Text("Sign-in itself is just your email and password on Google's " +
                 "or Microsoft's page. But Google and Microsoft require every " +
                 "app to have its own free registration before their sign-in " +
                 "pages will open. Create each one once, paste the ID here, " +
                 "and you never touch this again. IDs are stored in Keychain.")
                .font(.subheadline)
                .foregroundStyle(.white.opacity(0.75))

            Divider().overlay(Color.white.opacity(0.14))

            Text("Google client ID")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.white)
            Text("1. Go to console.cloud.google.com and create a project.\n" +
                 "2. APIs and Services, then Library: enable the Gmail API.\n" +
                 "3. APIs and Services, then OAuth consent screen: External, " +
                 "add your own email as a test user.\n" +
                 "4. Credentials, Create credentials, OAuth client ID, " +
                 "type iOS, bundle ID com.c12n.mailsweep.\n" +
                 "5. Paste the Client ID here. It ends with " +
                 "apps.googleusercontent.com.")
                .font(.caption)
                .foregroundStyle(.white.opacity(0.7))
            TextField("1234567890-abc.apps.googleusercontent.com",
                      text: $googleClientID)
                .autocapitalization(.none)
                .autocorrectionDisabled()
                .font(.caption)
                .padding(11)
                .background(Color.white.opacity(0.09),
                            in: RoundedRectangle(cornerRadius: 11))
                .foregroundStyle(.white)

            Divider().overlay(Color.white.opacity(0.14))

            Text("Microsoft client ID")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.white)
            Text("1. Go to entra.microsoft.com, App registrations, " +
                 "New registration.\n" +
                 "2. Supported account types: accounts in any organizational " +
                 "directory and personal Microsoft accounts.\n" +
                 "3. Redirect URI: platform Mobile and desktop applications, " +
                 "value msauth.com.c12n.mailsweep://auth\n" +
                 "4. API permissions, Microsoft Graph, Delegated: " +
                 "Mail.ReadWrite, User.Read, offline_access.\n" +
                 "5. Paste the Application (client) ID here.")
                .font(.caption)
                .foregroundStyle(.white.opacity(0.7))
            TextField("00000000-0000-0000-0000-000000000000",
                      text: $microsoftClientID)
                .autocapitalization(.none)
                .autocorrectionDisabled()
                .font(.caption)
                .padding(11)
                .background(Color.white.opacity(0.09),
                            in: RoundedRectangle(cornerRadius: 11))
                .foregroundStyle(.white)

            Button {
                let google = googleClientID.trimmingCharacters(in: .whitespacesAndNewlines)
                let microsoft = microsoftClientID.trimmingCharacters(in: .whitespacesAndNewlines)
                var failures: [String] = []
                if google.isEmpty {
                    Keychain.delete(Keychain.googleClientID)
                } else if !Keychain.set(google, for: Keychain.googleClientID) {
                    failures.append("Google")
                }
                if microsoft.isEmpty {
                    Keychain.delete(Keychain.microsoftClientID)
                } else if !Keychain.set(microsoft,
                                         for: Keychain.microsoftClientID) {
                    failures.append("Microsoft")
                }
                if failures.isEmpty {
                    savedNoteIsError = false
                    savedNote = "Saved. You can sign in from Add Account now."
                } else {
                    savedNoteIsError = true
                    savedNote = "Could not save the " +
                        failures.joined(separator: " and ") +
                        " client ID to the Keychain. It was not saved; " +
                        "unlock the device and try again."
                }
            } label: {
                Text("Save client IDs")
                    .font(.headline)
                    .foregroundStyle(.white)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 13)
                    .background(
                        LinearGradient(colors: [.cyan, .teal],
                                       startPoint: .leading, endPoint: .trailing),
                        in: RoundedRectangle(cornerRadius: 14))
            }
            if let savedNote = savedNote {
                Text(savedNote)
                    .font(.caption)
                    .foregroundStyle(savedNoteIsError ? .red : .green)
            }
            Text("Prefer not to do this at all? Gmail and iCloud also connect " +
                 "with an app password from the Add Account screen, no " +
                 "registration needed. Outlook sign-in does need the " +
                 "Microsoft registration above.")
                .font(.caption)
                .foregroundStyle(.white.opacity(0.65))
        }
        .padding(18)
        .glassCard()
    }

    private var aboutCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            sectionTitle("About", icon: "info.circle.fill")
            Text("MailSweep 1.0.9 | Copyright (c) 2026 c12n Apps")
                .font(.subheadline)
                .foregroundStyle(.white.opacity(0.8))
            Text("Cleaning runs entirely on this iPhone. Passwords are never " +
                 "seen by the app: Google and Microsoft sign-in happens on " +
                 "their pages, and app passwords stay in Keychain. Trashed " +
                 "mail goes to Trash or Deleted Items, never permanent delete.")
                .font(.caption)
                .foregroundStyle(.white.opacity(0.65))
            if !state.activity.isEmpty {
                Button("Clear activity log", role: .destructive) {
                    state.clearActivity()
                }
                .font(.subheadline.weight(.semibold))
            }
        }
        .padding(18)
        .glassCard()
    }

    private func sectionTitle(_ title: String, icon: String) -> some View {
        Label(title, systemImage: icon)
            .font(.headline)
            .foregroundStyle(.white)
    }
}


/// One-time client ID setup, shown directly when Sign in with Google or
/// Microsoft is tapped before a client ID exists. Sign-in must never
/// silently do nothing: this sheet is where that tap lands, with the
/// step-by-step guide and the paste field, and saving continues
/// straight into the provider sign-in page.
struct AdvancedSetupSheet: View {
    let provider: Provider
    var onSaved: () -> Void

    @Environment(\.dismiss) var dismiss
    @State private var clientID = ""
    @State private var errorMessage: String?

    private var isGoogle: Bool { provider == .gmail }
    private var providerName: String { isGoogle ? "Google" : "Microsoft" }

    var body: some View {
        NavigationStack {
            ZStack {
                AppBackground()
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        Label("One-time \(providerName) setup",
                              systemImage: "wrench.and.screwdriver.fill")
                            .font(.title3.weight(.bold))
                            .foregroundStyle(.white)
                        Text("Sign-in itself is just your email and password " +
                             "on \(providerName)'s page. But \(providerName) " +
                             "requires every app to have its own free " +
                             "registration before that page will open, and " +
                             "MailSweep does not have one yet on this iPhone. " +
                             "Create it once below, paste the ID, and " +
                             "sign-in opens right away. You never do this again.")
                            .font(.subheadline)
                            .foregroundStyle(.white.opacity(0.8))
                        Text(guide)
                            .font(.subheadline)
                            .foregroundStyle(.white.opacity(0.85))
                            .padding(16)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .glassCard()
                        Text(isGoogle ? "Google client ID" : "Microsoft client ID")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.white)
                        TextField(isGoogle
                                  ? "1234567890-abc.apps.googleusercontent.com"
                                  : "00000000-0000-0000-0000-000000000000",
                                  text: $clientID)
                            .autocapitalization(.none)
                            .autocorrectionDisabled()
                            .font(.caption)
                            .padding(13)
                            .background(Color.white.opacity(0.09),
                                        in: RoundedRectangle(cornerRadius: 12))
                            .foregroundStyle(.white)
                        if let errorMessage = errorMessage {
                            Text(errorMessage)
                                .font(.subheadline)
                                .foregroundStyle(.red)
                        }
                        Button {
                            save()
                        } label: {
                            Text("Save and sign in with \(providerName)")
                                .font(.headline)
                                .foregroundStyle(.white)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 15)
                                .background(
                                    LinearGradient(colors: [.cyan, .teal],
                                                   startPoint: .leading,
                                                   endPoint: .trailing),
                                    in: RoundedRectangle(cornerRadius: 16))
                        }
                        if isGoogle {
                            Text("Prefer to skip this? Close this sheet and " +
                                 "use the Gmail app password option instead. " +
                                 "It needs no registration at all.")
                                .font(.caption)
                                .foregroundStyle(.white.opacity(0.65))
                        }
                    }
                    .padding(18)
                }
            }
            .navigationTitle("Advanced setup")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
            }
        }
    }

    private var guide: String {
        if isGoogle {
            return "1. Go to console.cloud.google.com and create a project.\n" +
                "2. APIs and Services, then Library: enable the Gmail API.\n" +
                "3. APIs and Services, then OAuth consent screen: External, " +
                "add your own email as a test user.\n" +
                "4. Credentials, Create credentials, OAuth client ID, " +
                "type iOS, bundle ID com.c12n.mailsweep.\n" +
                "5. Paste the Client ID below. It ends with " +
                "apps.googleusercontent.com."
        }
        return "1. Go to entra.microsoft.com, App registrations, " +
            "New registration.\n" +
            "2. Supported account types: accounts in any organizational " +
            "directory and personal Microsoft accounts.\n" +
            "3. Redirect URI: platform Mobile and desktop applications, " +
            "value msauth.com.c12n.mailsweep://auth\n" +
            "4. API permissions, Microsoft Graph, Delegated: " +
            "Mail.ReadWrite, User.Read, offline_access.\n" +
            "5. Paste the Application (client) ID below."
    }

    private func save() {
        let value = clientID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else {
            errorMessage = "Paste the \(providerName) client ID first, " +
                "using the steps above. Nothing is saved yet."
            return
        }
        if isGoogle && !value.hasSuffix("apps.googleusercontent.com") {
            errorMessage = "That does not look like a Google iOS client ID. " +
                "It should end with apps.googleusercontent.com."
            return
        }
        let key = isGoogle ? Keychain.googleClientID : Keychain.microsoftClientID
        guard Keychain.set(value, for: key) else {
            errorMessage = "Could not save to Keychain. Unlock your iPhone and try again."
            return
        }
        dismiss()
        onSaved()
    }
}
