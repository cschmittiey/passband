import AppKit
import SwiftUI

/// The Quiet Instrument shell: tuned rail, full-width center lens, and one
/// contextual inspector that is closed until invoked (ui-direction §2).
struct RootView: View {
    @Bindable var model: AppModel

    var body: some View {
        NavigationSplitView {
            RailView(model: model)
                .navigationSplitViewColumnWidth(
                    min: Layout.railIdealWidth - 48, ideal: Layout.railIdealWidth, max: Layout.railIdealWidth + 60
                )
        } detail: {
            RoomView(model: model)
                .inspector(isPresented: $model.inspectorPresented) {
                    InspectorView(model: model)
                        .inspectorColumnWidth(
                            min: Layout.inspectorIdealWidth - 40, ideal: Layout.inspectorIdealWidth,
                            max: Layout.inspectorIdealWidth + 80
                        )
                }
        }
        // Ordinary controls use the primary accent, never the user's system
        // accent, so purple can stay reserved for encryption.
        .tint(Roles.accent)
        .onExitCommand { model.popTransientLayer() }
        .sheet(isPresented: $model.deckPresented) {
            CommandDeckView(model: model)
        }
        // The Dock badge follows the global unread mode (ui-direction §1.2).
        .onChange(of: model.dockBadge) { _, badge in
            NSApp.dockTile.badgeLabel = badge
        }
        .onAppear {
            NSApp.dockTile.badgeLabel = model.dockBadge
        }
        .toolbar {
            ToolbarItem(placement: .status) {
                DemoHubBadge(model: model)
            }
            ToolbarItem(placement: .primaryAction) {
                Button {
                    model.openDeck()
                } label: {
                    Label("Command Deck", systemImage: "command")
                }
                .help("Command Deck (⌘K): rooms and the carve, move, crystallize, propose verbs")
            }
            ToolbarItem(placement: .primaryAction) {
                Button {
                    model.inspectorPresented.toggle()
                } label: {
                    Label("Inspector", systemImage: "sidebar.trailing")
                }
                .help("Show or hide the inspector (⌥⌘I)")
            }
        }
    }
}

/// Always visible, so nobody mistakes the in-app stand-in for a real Hub.
private struct DemoHubBadge: View {
    let model: AppModel

    var body: some View {
        Button {
            model.inspectorMode = .context
            model.inspectorPresented = true
        } label: {
            HStack(spacing: Theme.Spacing.xs) {
                Circle()
                    .fill(model.hubOnline ? Roles.healthy : Roles.warning)
                    .frame(width: Theme.Spacing.sm, height: Theme.Spacing.sm)
                    .accessibilityHidden(true)
                Text(model.hubOnline ? "Demo hub" : "Demo hub · offline")
            }
            .themeFont(Theme.TypeScale.caption)
            .foregroundStyle(model.hubOnline ? Roles.inkSecondary : Roles.warning)
        }
        .buttonStyle(.borderless)
        .help("This build talks to a stand-in hub inside the app. Show details.")
        .accessibilityLabel(model.hubOnline ? "Demo hub, inside the app, online" : "Demo hub, inside the app, offline")
    }
}
