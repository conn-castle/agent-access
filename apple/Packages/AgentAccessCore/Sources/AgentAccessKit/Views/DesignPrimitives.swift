import SwiftUI

extension Color {
    #if os(macOS)
    public static let requestCanvas = Color(nsColor: NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua
            ? NSColor(calibratedWhite: 0.115, alpha: 1)
            : NSColor(calibratedRed: 0.953, green: 0.965, blue: 0.984, alpha: 1)
    })
    static let requestSurface = Color(nsColor: .controlBackgroundColor)
    #else
    public static let requestCanvas = Color(uiColor: .systemGroupedBackground)
    static let requestSurface = Color(uiColor: .secondarySystemGroupedBackground)
    #endif
    static let requestSelection = Color.accentColor.opacity(0.13)
}

extension View {
    func requestGroup() -> some View {
        let shape = RoundedRectangle(cornerRadius: 14, style: .continuous)
        return background(Color.requestSurface, in: shape)
            .overlay(shape.strokeBorder(.primary.opacity(0.12)).allowsHitTesting(false))
    }
}

/// Stacks rows with a divider between each pair.
struct DividedRows<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        VStack(spacing: 0) {
            Group(subviews: content) { rows in
                ForEach(rows) { row in
                    if row.id != rows.first?.id { Divider() }
                    row
                }
            }
        }
    }
}

/// High-contrast primary button style that retains its fill even inside
/// non-activating macOS floating panels where `.borderedProminent` desaturates to gray.
public struct PrimaryActionButtonStyle: ButtonStyle {
    public var fullWidth: Bool
    public var compact: Bool

    public init(fullWidth: Bool = false, compact: Bool = false) {
        self.fullWidth = fullWidth
        self.compact = compact
    }

    @Environment(\.isEnabled) private var isEnabled

    public func makeBody(configuration: Configuration) -> some View {
        let shape: AnyShape = {
            #if os(iOS)
            if compact && !fullWidth {
                return AnyShape(Capsule())
            }
            #endif
            return AnyShape(RoundedRectangle(cornerRadius: compact ? 8 : 10, style: .continuous))
        }()

        return configuration.label
            .font(compact ? .subheadline.weight(.semibold) : .body.weight(.semibold))
            .foregroundStyle(.white)
            .padding(.horizontal, compact ? 14 : 16)
            .padding(.vertical, compact ? 7 : 10)
            .frame(maxWidth: fullWidth ? .infinity : nil)
            .background(shape.fill(configuration.role == .destructive ? Color.red : Color.accentColor))
            .opacity(!isEnabled ? 0.40 : (configuration.isPressed ? 0.85 : 1.0))
            .contentShape(shape)
    }
}

#if os(iOS)
/// Tells its content whether a list and its detail fit side by side.
/// Narrower layouts, including iPad with the tab sidebar open, push details instead.
public struct WideLayoutReader<Content: View>: View {
    @Environment(\.horizontalSizeClass) private var sizeClass
    private let content: (Bool) -> Content

    public init(@ViewBuilder content: @escaping (_ isWide: Bool) -> Content) {
        self.content = content
    }

    public var body: some View {
        GeometryReader { geometry in
            content(sizeClass == .regular && geometry.size.width >= 700)
        }
    }
}

/// A list beside its detail. The sidebar toggle shows only while the list is collapsed,
/// so the list can always be reopened without a second toggle when both are visible.
public struct ListDetailSplit<Sidebar: View, Detail: View>: View {
    @State private var ownColumns: NavigationSplitViewVisibility = .all
    private let sharedColumns: Binding<NavigationSplitViewVisibility>?
    private let sidebar: Sidebar
    private let detail: Detail

    /// Pass `columns` only when the owner needs to reopen the list itself.
    public init(
        columns: Binding<NavigationSplitViewVisibility>? = nil,
        @ViewBuilder sidebar: () -> Sidebar,
        @ViewBuilder detail: () -> Detail
    ) {
        sharedColumns = columns
        self.sidebar = sidebar()
        self.detail = detail()
    }

    public var body: some View {
        let columns = sharedColumns ?? $ownColumns
        NavigationSplitView(columnVisibility: columns) {
            sidebar.toolbar(removing: columns.wrappedValue == .detailOnly ? nil : .sidebarToggle)
        } detail: {
            detail
        }
        .navigationSplitViewStyle(.balanced)
    }
}
#endif

public enum StatusBannerTone: Sendable {
    case info
    case warning
    case error
    case success

    var color: Color {
        switch self {
        case .info: return .accentColor
        case .warning: return .orange
        case .error: return .red
        case .success: return .green
        }
    }

    var systemImage: String {
        switch self {
        case .info: return "info.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .error: return "exclamationmark.circle.fill"
        case .success: return "checkmark.circle.fill"
        }
    }
}

public struct StatusBanner: View {
    public let tone: StatusBannerTone
    public let message: String
    public let actionTitle: String?
    public let onAction: (() -> Void)?
    public let onDismiss: (() -> Void)?

    public init(
        tone: StatusBannerTone,
        message: String,
        actionTitle: String? = nil,
        onAction: (() -> Void)? = nil,
        onDismiss: (() -> Void)? = nil
    ) {
        self.tone = tone
        self.message = message
        self.actionTitle = actionTitle
        self.onAction = onAction
        self.onDismiss = onDismiss
    }

    public var body: some View {
        HStack(alignment: .center, spacing: 10) {
            Image(systemName: tone.systemImage)
                .foregroundStyle(tone.color)
                .font(.subheadline)

            Text(message)
                .font(.subheadline)
                .foregroundStyle(tone == .error ? tone.color : .primary)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)

            if let actionTitle, let onAction {
                Button(actionTitle, action: onAction)
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            }

            if let onDismiss {
                Button(action: onDismiss) {
                    Image(systemName: "xmark")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .padding(4)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Dismiss")
            }
        }
        .padding(12)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(tone.color.opacity(0.10))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(tone.color.opacity(0.20), lineWidth: 1)
        )
    }
}
