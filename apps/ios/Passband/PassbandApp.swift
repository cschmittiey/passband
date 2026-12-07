// SPDX-License-Identifier: AGPL-3.0-only
import SwiftUI

@main @MainActor
struct PassbandApp: App {
    @State private var model: PhoneModel
    private let demoDirectory: URL
    private let seed = Bundle.main.url(forResource: "demo", withExtension: "sqlite")

    init() {
        let arguments = ProcessInfo.processInfo.arguments
        #if DEBUG
        let testing = arguments.contains("-ui-testing")
        #else
        let testing = false
        #endif
        let files = FileManager.default
        let support = files.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        demoDirectory = testing
            ? files.temporaryDirectory.appendingPathComponent("passband-qa-\(UUID().uuidString)", isDirectory: true)
            : support.appendingPathComponent("Passband/OfflineDemo-v1", isDirectory: true)
        _model = State(initialValue: PhoneModel(defaults: testing ? nil : .standard))
    }

    var body: some Scene {
        WindowGroup {
            Group {
                if model.ready {
                    PhoneRoot(model: model)
                } else if let error = model.bootError {
                    ContentUnavailableView {
                        Label("Sample rooms unavailable", systemImage: "externaldrive.badge.exclamationmark")
                    } description: {
                        Text(error)
                    } actions: {
                        Button("Try again", action: start)
                    }
                } else {
                    ProgressView("Opening offline demo")
                }
            }
            .tint(PhoneTheme.accent)
            .task { await model.start(directory: demoDirectory, seed: seed) }
        }
    }

    private func start() {
        Task { await model.start(directory: demoDirectory, seed: seed) }
    }
}

private enum HomeTab: Hashable {
    case resonance, rooms, reader, privateSpaces
}

struct PhoneRoot: View {
    let model: PhoneModel
    @State private var selected: HomeTab = .resonance
    @State private var showAttention = false

    var body: some View {
        TabView(selection: $selected) {
            Tab("Resonance", systemImage: "waveform", value: .resonance) {
                NavigationStack {
                    ResonancePage(model: model)
                        .toolbar { attentionButton }
                }
            }
            Tab("Rooms", systemImage: "bubble.left.and.bubble.right", value: .rooms) {
                NavigationStack {
                    RoomsPage(model: model)
                        .toolbar { attentionButton }
                }
            }
            Tab("Reader", systemImage: "book", value: .reader) {
                NavigationStack { ReaderPage(model: model) }
            }
            Tab("Private", systemImage: "lock", value: .privateSpaces) {
                NavigationStack { PrivatePage() }
            }
        }
        .tabViewStyle(.sidebarAdaptable)
        .sheet(isPresented: $showAttention) { AttentionSettings(preferences: model.preferences) }
    }

    private var attentionButton: some ToolbarContent {
        ToolbarItem(placement: .topBarTrailing) {
            Button { showAttention = true } label: { Label("Attention settings", systemImage: "slider.horizontal.3") }
                .accessibilityIdentifier("attention-settings")
        }
    }
}
