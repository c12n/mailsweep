import SwiftUI

/// Liquid Glass styling with a material fallback for older iOS versions.
struct GlassCard: ViewModifier {
    var cornerRadius: CGFloat = 20

    func body(content: Content) -> some View {
        if #available(iOS 26.0, *) {
            content
                .glassEffect(.regular, in: RoundedRectangle(cornerRadius: cornerRadius))
        } else {
            content
                .background(.ultraThinMaterial,
                            in: RoundedRectangle(cornerRadius: cornerRadius))
                .overlay(
                    RoundedRectangle(cornerRadius: cornerRadius)
                        .strokeBorder(Color.white.opacity(0.18), lineWidth: 1))
        }
    }
}

extension View {
    func glassCard(cornerRadius: CGFloat = 20) -> some View {
        modifier(GlassCard(cornerRadius: cornerRadius))
    }
}

struct AppBackground: View {
    var body: some View {
        ZStack {
            LinearGradient(
                colors: [
                    Color(red: 0.04, green: 0.10, blue: 0.22),
                    Color(red: 0.02, green: 0.22, blue: 0.30),
                    Color(red: 0.05, green: 0.35, blue: 0.32)
                ],
                startPoint: .topLeading, endPoint: .bottomTrailing)
            Circle()
                .fill(Color.cyan.opacity(0.25))
                .frame(width: 340, height: 340)
                .blur(radius: 90)
                .offset(x: 140, y: -260)
            Circle()
                .fill(Color.teal.opacity(0.22))
                .frame(width: 300, height: 300)
                .blur(radius: 90)
                .offset(x: -150, y: 300)
        }
        .ignoresSafeArea()
    }
}

extension Provider {
    var tint: Color {
        switch self {
        case .gmail: return .red
        case .outlook: return .blue
        case .icloud: return .cyan
        case .demo: return .purple
        }
    }
}

struct ProviderIcon: View {
    var provider: Provider
    var size: CGFloat = 44

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.28)
                .fill(provider.tint.gradient)
                .frame(width: size, height: size)
            Image(systemName: provider.symbol)
                .font(.system(size: size * 0.46, weight: .semibold))
                .foregroundStyle(.white)
        }
    }
}
