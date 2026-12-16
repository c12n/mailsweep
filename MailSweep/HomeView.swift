import SwiftUI

struct HomeView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dynamicTypeSize) var dynamicTypeSize
    @State private var showAddAccount = false

    var body: some View {
        NavigationStack {
            ZStack {
                AppBackground()
                ScrollView {
                    VStack(spacing: 18) {
                        header
                        if state.accounts.isEmpty {
                            emptyState
                        } else {
                            accountsCard
                            cleanButton
                            if state.isCleaning {
                                progressCard
                            }
                            if let run = state.lastRun {
                                lastCleanCard(run)
                            }
                        }
                    }
                    .padding(.horizontal, 18)
                    .padding(.top, 8)
                    .padding(.bottom, 28)
                }
            }
            .navigationTitle("MailSweep")
            .navigationBarTitleDisplayMode(.large)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        showAddAccount = true
                    } label: {
                        Image(systemName: "plus.circle.fill")
                            .font(.title3)
                    }
                    .accessibilityLabel("Add account")
                }
            }
            .sheet(isPresented: $showAddAccount) {
                AddAccountView()
                    .environmentObject(state)
            }
            .onAppear {
                // Simulator proof hook: -addAccount opens Add Account.
                // Delayed: a sheet requested during first render is
                // dropped by SwiftUI.
                if ProcessInfo.processInfo.arguments.contains(where: {
                    $0.hasPrefix("-addAccount") || $0.hasPrefix("-setup")
                }) {
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) {
                        showAddAccount = true
                    }
                }
            }
        }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("One tap. Every inbox.")
                .font(.title2.bold())
                .foregroundStyle(.white)
            Text("Link Gmail, Outlook and iCloud Mail, then press Clean. " +
                 "Scam, junk and spam go to Trash. Real mail is never touched.")
                .font(.subheadline)
                .foregroundStyle(.white.opacity(0.75))
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var emptyState: some View {
        VStack(spacing: 16) {
            Image(systemName: "envelope.open.fill")
                .font(.system(size: 54))
                .foregroundStyle(.cyan)
            Text("No accounts linked yet")
                .font(.headline)
                .foregroundStyle(.white)
            Text("Sign in with Google or Microsoft, or connect iCloud Mail " +
                 "with an app password. It takes under a minute per account.")
                .font(.subheadline)
                .multilineTextAlignment(.center)
                .foregroundStyle(.white.opacity(0.75))
            Button {
                showAddAccount = true
            } label: {
                Label("Add an account", systemImage: "plus")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 14)
            }
            .buttonStyle(.borderedProminent)
            .tint(.cyan)
            Button("Try Demo Mode first") {
                state.enableDemoMode()
            }
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(.cyan)
        }
        .padding(24)
        .glassCard()
    }

    private var accountsCard: some View {
        VStack(spacing: 0) {
            ForEach(state.accounts) { account in
                HStack(spacing: 12) {
                    ProviderIcon(provider: account.provider)
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(account.displayName)
                                .font(.body.weight(.semibold))
                                .foregroundStyle(.white)
                                .lineLimit(1)
                            if account.isDemo && !dynamicTypeSize.isAccessibilitySize {
                                Text("DEMO")
                                    .font(.caption2.bold())
                                    .lineLimit(1)
                                    .fixedSize()
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.purple.opacity(0.5), in: Capsule())
                                    .foregroundStyle(.white)
                            }
                        }
                        Text(accountSubtitle(account))
                            .font(.caption)
                            .foregroundStyle(.white.opacity(0.65))
                            .lineLimit(1)
                    }
                    Spacer()
                    if dynamicTypeSize.isAccessibilitySize {
                        // At accessibility text sizes the name needs the
                        // full width; the count column would crush it.
                        EmptyView()
                    } else if state.isCleaning && state.cleaningAccountEmail == account.email {
                        ProgressView()
                            .tint(.cyan)
                    } else if let count = account.lastTrashedCount {
                        VStack(alignment: .trailing, spacing: 1) {
                            Text("\(count)")
                                .font(.headline)
                                .foregroundStyle(.cyan)
                            Text("trashed")
                                .font(.caption2)
                                .foregroundStyle(.white.opacity(0.6))
                        }
                    }
                }
                .padding(.vertical, 10)
                .padding(.horizontal, 16)
                .contextMenu {
                    Button(role: .destructive) {
                        state.removeAccount(account)
                    } label: {
                        Label("Remove account", systemImage: "trash")
                    }
                }
                if account.id != state.accounts.last?.id {
                    Divider().overlay(Color.white.opacity(0.12))
                        .padding(.leading, 72)
                }
            }
            Divider().overlay(Color.white.opacity(0.12))
            Button {
                showAddAccount = true
            } label: {
                Label("Add another account", systemImage: "plus.circle.fill")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.cyan)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 12)
            }
        }
        .glassCard()
    }

    private func accountSubtitle(_ account: MailAccount) -> String {
        var parts = [account.provider.title, account.authMethod.title]
        if account.displayName != account.email {
            parts.insert(account.email, at: 0)
        }
        if let date = account.lastCleanedAt {
            let formatter = RelativeDateTimeFormatter()
            parts.append("cleaned \(formatter.localizedString(for: date, relativeTo: Date()))")
        }
        return parts.joined(separator: " | ")
    }

    private var cleanButton: some View {
        Button {
            Task { await state.cleanAll() }
        } label: {
            HStack(spacing: 10) {
                if state.isCleaning {
                    ProgressView().tint(.white)
                    Text("Cleaning...")
                } else {
                    Image(systemName: "sparkles")
                    Text("Clean All Inboxes")
                }
            }
            .font(.title3.bold())
            .foregroundStyle(.white)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 20)
            .background(
                LinearGradient(colors: [.cyan, .teal],
                               startPoint: .leading, endPoint: .trailing),
                in: RoundedRectangle(cornerRadius: 24))
            .shadow(color: .cyan.opacity(0.45), radius: 18, y: 6)
        }
        .disabled(state.isCleaning)
        .opacity(state.isCleaning ? 0.75 : 1)
    }

    private var progressCard: some View {
        HStack(spacing: 12) {
            ProgressView().tint(.cyan)
            Text(state.cleaningStatus)
                .font(.subheadline)
                .foregroundStyle(.white.opacity(0.85))
            Spacer()
        }
        .padding(16)
        .glassCard()
    }

    private func lastCleanCard(_ run: CleanRun) -> some View {
        Button {
            state.showResults = true
        } label: {
            HStack(spacing: 14) {
                Image(systemName: "checkmark.seal.fill")
                    .font(.title2)
                    .foregroundStyle(.green)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Last clean: \(run.totalTrashed) trashed")
                        .font(.body.weight(.semibold))
                        .foregroundStyle(.white)
                    Text("\(run.totalScanned) scanned | \(run.totalBorderline) left alone | \(run.date.formatted(date: .abbreviated, time: .shortened))")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.65))
                }
                Spacer()
                Image(systemName: "chevron.right")
                    .foregroundStyle(.white.opacity(0.5))
            }
            .padding(16)
            .glassCard()
        }
        .buttonStyle(.plain)
    }
}
