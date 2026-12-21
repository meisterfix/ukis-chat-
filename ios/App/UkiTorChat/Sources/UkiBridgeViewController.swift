import UIKit
import Capacitor

/// Startansicht der App. Meldet das eigene Tor-Plugin bei Capacitor an.
@objc(UkiBridgeViewController)
open class UkiBridgeViewController: CAPBridgeViewController {
    override open func capacitorDidLoad() {
        bridge?.registerPluginInstance(TorChatPlugin())
    }
}
