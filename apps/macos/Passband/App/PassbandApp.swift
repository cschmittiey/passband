import SwiftUI

@main
struct PassbandApp: App {
    @State private var bootstrap = AppBootstrap()

    /// Hosted unit tests load this binary; they build their own models.
    private static let isTestHost =
        ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil

    var body: some Scene {
        // One main window: the model (composer, outbox view, selection)
        // belongs to it, and a second copy would only fight over it.
        Window("Passband", id: "main") {
            BootstrapView(bootstrap: bootstrap)
                .task {
                    guard !Self.isTestHost else { return }
                    await bootstrap.start()
                }
        }
        .defaultSize(width: 1100, height: 720)
        .commands {
            CommandMenu("Go") {
                Button("Previous Room") { bootstrap.model?.cycleRoom(by: -1) }
                    .keyboardShortcut(.upArrow, modifiers: .option)
                Button("Next Room") { bootstrap.model?.cycleRoom(by: 1) }
                    .keyboardShortcut(.downArrow, modifiers: .option)
            }
            CommandGroup(after: .sidebar) {
                Button("Command Deck") { bootstrap.model?.openDeck() }
                    .keyboardShortcut("k", modifiers: .command)
                Button("Toggle Inspector") { bootstrap.model?.inspectorPresented.toggle() }
                    .keyboardShortcut("i", modifiers: [.command, .option])
            }
        }
    }
}

private struct BootstrapView: View {
    let bootstrap: AppBootstrap

    var body: some View {
        switch bootstrap.phase {
        case .starting:
            ProgressView("Opening your conversation…")
                .themeFont(Theme.TypeScale.bodyMd)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        case let .ready(model):
            RootView(model: model)
        case let .failed(reason):
            ContentUnavailableView {
                Label("Passband could not open its local store", systemImage: "exclamationmark.triangle")
            } description: {
                Text(reason).themeFont(Theme.TypeScale.mono)
            }
        }
    }
}
