import SwiftUI

struct ContentView: View {
    @EnvironmentObject var state: AppState
    @State private var didAutoClean = false
    // Simulator proof hooks: -tabActivity / -tabSettings open that tab.
    @State private var selectedTab = ProcessInfo.processInfo.arguments.contains("-tabSettings")
        ? 2
        : (ProcessInfo.processInfo.arguments.contains("-tabActivity") ? 1 : 0)

    var body: some View {
        TabView(selection: $selectedTab) {
            HomeView()
                .tabItem { Label("Clean", systemImage: "sparkles") }
                .tag(0)
            ActivityView()
                .tabItem { Label("Activity", systemImage: "clock.arrow.circlepath") }
                .tag(1)
            SettingsView()
                .tabItem { Label("Settings", systemImage: "gearshape.fill") }
                .tag(2)
        }
        .tint(.cyan)
        .sheet(isPresented: $state.showResults) {
            if let run = state.lastRun {
                ResultsView(run: run)
                    .environmentObject(state)
            }
        }
        .onAppear {
            // Simulator proof hook: -demoClean enables demo accounts and
            // runs a full clean so the results screen can be captured.
            if !didAutoClean,
               ProcessInfo.processInfo.arguments.contains("-demoClean") {
                didAutoClean = true
                Task {
                    try? await Task.sleep(nanoseconds: 800_000_000)
                    await state.cleanAll()
                }
            }
        }
    }
}
