import SwiftUI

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
