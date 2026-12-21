import UIKit

/// Verdeckt den Bildschirminhalt, wenn die App in den App-Umschalter geht oder der Bildschirm
/// aufgenommen/gespiegelt wird. (iOS erlaubt nicht, Bildschirmfotos ganz zu verbieten wie Android.)
public final class PrivacyShield {
    public static let shared = PrivacyShield()
    private var cover: UIView?
    private var tokens: [NSObjectProtocol] = []

    public func install() {
        let nc = NotificationCenter.default
        tokens.append(nc.addObserver(forName: UIApplication.willResignActiveNotification, object: nil, queue: .main) { [weak self] _ in self?.show() })
        tokens.append(nc.addObserver(forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: .main) { [weak self] _ in self?.show() })
        tokens.append(nc.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in self?.update() })
        tokens.append(nc.addObserver(forName: UIScreen.capturedDidChangeNotification, object: nil, queue: .main) { [weak self] _ in self?.update() })
    }

    private func update() {
        if UIScreen.main.isCaptured { show() } else { hide() }
    }

    private func keyWindow() -> UIWindow? {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap { $0.windows }
            .first { $0.isKeyWindow } ?? UIApplication.shared.windows.first
    }

    private func show() {
        guard cover == nil, let w = keyWindow() else { return }
        let v = UIView(frame: w.bounds)
        v.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        v.backgroundColor = UIColor(red: 11 / 255, green: 18 / 255, blue: 32 / 255, alpha: 1)
        let label = UILabel()
        label.text = "UKI CHAT"
        label.textColor = UIColor(white: 1, alpha: 0.85)
        label.font = .systemFont(ofSize: 28, weight: .bold)
        label.translatesAutoresizingMaskIntoConstraints = false
        v.addSubview(label)
        NSLayoutConstraint.activate([
            label.centerXAnchor.constraint(equalTo: v.centerXAnchor),
            label.centerYAnchor.constraint(equalTo: v.centerYAnchor)
        ])
        w.addSubview(v)
        cover = v
    }

    private func hide() {
        cover?.removeFromSuperview()
        cover = nil
    }
}
