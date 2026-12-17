import SwiftUI

struct ResultsView: View {
    var run: CleanRun
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) var dismiss

    var body: some View {
        NavigationStack {
            ZStack {
                AppBackground()
                ScrollView {
                    VStack(spacing: 16) {
                        summaryCard
                        ForEach(run.results) { result in
                            accountResultCard(result)
                        }
                        Text("Trashed mail goes to Trash or Deleted Items and " +
                             "can be recovered there. MailSweep never deletes " +
                             "anything permanently.")
                            .font(.caption)
                            .foregroundStyle(.white.opacity(0.6))
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 8)
                    }
                    .padding(18)
                }
            }
            .navigationTitle("Clean Results")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }

    private var summaryCard: some View {
        HStack(spacing: 0) {
            summaryStat(value: "\(run.totalTrashed)", label: "Trashed", color: .cyan)
            summaryStat(value: "\(run.totalScanned)", label: "Scanned", color: .white)
            summaryStat(value: "\(run.totalBorderline)", label: "Left alone", color: .orange)
        }
        .padding(.vertical, 18)
        .glassCard()
    }

    private func summaryStat(value: String, label: String, color: Color) -> some View {
        VStack(spacing: 3) {
            Text(value)
                .font(.system(size: 32, weight: .bold, design: .rounded))
                .foregroundStyle(color)
            Text(label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.white.opacity(0.65))
        }
        .frame(maxWidth: .infinity)
    }

    private func accountResultCard(_ result: AccountCleanResult) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                ProviderIcon(provider: Provider(rawValue: result.providerRaw) ?? .demo,
                             size: 36)
                VStack(alignment: .leading, spacing: 1) {
                    Text(result.accountEmail)
                        .font(.body.weight(.semibold))
                        .foregroundStyle(.white)
                        .lineLimit(1)
                    Text("\(result.scanned) scanned | \(result.trashed.count) trashed | \(result.borderline.count) left alone" +
                         ((result.alreadyMoved ?? 0) > 0
                          ? " | \(result.alreadyMoved ?? 0) already moved" : ""))
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.65))
                }
                Spacer()
            }

            if let error = result.error {
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    .font(.subheadline)
                    .foregroundStyle(.orange)
            }

            if !result.trashed.isEmpty {
                categoryBreakdown(result.trashed)
                Divider().overlay(Color.white.opacity(0.12))
                ForEach(result.trashed) { item in
                    itemRow(item, icon: "trash.fill", color: .red)
                }
            } else if result.error == nil {
                Label("Nothing to trash. This inbox is clean.",
                      systemImage: "checkmark.circle.fill")
                    .font(.subheadline)
                    .foregroundStyle(.green)
            }

            if !result.borderline.isEmpty {
                Divider().overlay(Color.white.opacity(0.12))
                Text("Left alone (borderline)")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.orange)
                ForEach(result.borderline) { item in
                    itemRow(item, icon: "questionmark.circle.fill", color: .orange)
                }
            }
        }
        .padding(16)
        .glassCard()
    }

    private func categoryBreakdown(_ items: [ResultItem]) -> some View {
        let grouped = Dictionary(grouping: items, by: { $0.category })
            .map { (category: $0.key, count: $0.value.count) }
            .sorted { $0.count > $1.count }
        return FlowChips(chips: grouped.map { "\($0.category) x\($0.count)" })
    }

    private func itemRow(_ item: ResultItem, icon: String, color: Color) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon)
                .foregroundStyle(color)
                .font(.caption)
                .padding(.top, 3)
            VStack(alignment: .leading, spacing: 1) {
                Text(item.subject.isEmpty ? "(no subject)" : item.subject)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.white)
                    .lineLimit(2)
                Text("\(item.sender) | \(item.folder) | \(item.category)")
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.6))
                    .lineLimit(1)
                if let email = item.senderEmail, !email.isEmpty {
                    if state.allowlist.contains(email.lowercased()) {
                        Label("Never trashed", systemImage: "shield.fill")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.green)
                    } else {
                        Button {
                            state.neverTrash(senderEmail: email)
                        } label: {
                            Label("Never trash this sender",
                                  systemImage: "shield")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.cyan)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            Spacer()
        }
    }
}

/// Simple wrapping chip row.
struct FlowChips: View {
    var chips: [String]

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            ForEach(Array(stride(from: 0, to: chips.count, by: 2)), id: \.self) { start in
                HStack(spacing: 6) {
                    ForEach(Array(chips[start..<min(start + 2, chips.count)]), id: \.self) { chip in
                        Text(chip)
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.cyan)
                            .padding(.horizontal, 9)
                            .padding(.vertical, 4)
                            .background(Color.cyan.opacity(0.16), in: Capsule())
                    }
                    Spacer()
                }
            }
        }
    }
}

struct ActivityView: View {
    @EnvironmentObject var state: AppState
    @State private var selectedRun: CleanRun?

    var body: some View {
        NavigationStack {
            ZStack {
                AppBackground()
                if state.activity.isEmpty {
                    VStack(spacing: 12) {
                        Image(systemName: "clock.arrow.circlepath")
                            .font(.system(size: 44))
                            .foregroundStyle(.cyan)
                        Text("No cleans yet")
                            .font(.headline)
                            .foregroundStyle(.white)
                        Text("Every clean run is recorded here.")
                            .font(.subheadline)
                            .foregroundStyle(.white.opacity(0.7))
                    }
                    .padding(28)
                    .glassCard()
                    .padding(18)
                } else {
                    ScrollView {
                        VStack(spacing: 12) {
                            ForEach(state.activity) { run in
                                Button {
                                    selectedRun = run
                                } label: {
                                    HStack(spacing: 14) {
                                        Image(systemName: run.errorCount > 0
                                              ? "exclamationmark.triangle.fill"
                                              : "checkmark.seal.fill")
                                            .font(.title3)
                                            .foregroundStyle(run.errorCount > 0 ? .orange : .green)
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text("\(run.totalTrashed) trashed")
                                                .font(.body.weight(.semibold))
                                                .foregroundStyle(.white)
                                            Text("\(run.date.formatted(date: .abbreviated, time: .shortened)) | \(run.totalScanned) scanned | \(run.results.count) account(s)")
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
                        .padding(18)
                    }
                }
            }
            .navigationTitle("Activity")
            .sheet(item: $selectedRun) { run in
                ResultsView(run: run)
            }
        }
    }
}
