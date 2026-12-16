import SwiftUI

struct ContentView: View {
    @EnvironmentObject var state: AppState
    @State private var didAutoClean = false

    var body: some View {
        TabView {
            HomeView()
                .tabItem { Label("Clean", systemImage: "sparkles") }
            ActivityView()
                .tabItem { Label("Activity", systemImage: "clock.arrow.circlepath") }
            SettingsView()
                .tabItem { Label("Settings", systemImage: "gearshape.fill") }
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
