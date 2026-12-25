import UIKit
import AVFoundation

/// Nativer QR-Scanner mit der iPhone-Kamera (statt Kamera im Web-Teil).
/// Liefert den gelesenen Text einmal zurück, oder nil bei Abbruch/Fehler.
final class QRScannerViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    private let session = AVCaptureSession()
    private var preview: AVCaptureVideoPreviewLayer?
    private var finished = false
    private var setupError: String?
    private let titleText: String
    private let onDone: (String?, String?) -> Void

    init(title: String, onDone: @escaping (_ text: String?, _ error: String?) -> Void) {
        self.titleText = title
        self.onDone = onDone
        super.init(nibName: nil, bundle: nil)
        modalPresentationStyle = .fullScreen
    }

    required init?(coder: NSCoder) { fatalError("nicht benutzt") }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = UIColor(red: 11 / 255, green: 18 / 255, blue: 32 / 255, alpha: 1)

        guard let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back)
                ?? AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else {
            setupError = "Keine Kamera gefunden"
            return
        }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { setupError = "Kamera nicht nutzbar"; return }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        if output.availableMetadataObjectTypes.contains(.qr) { output.metadataObjectTypes = [.qr] }

        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        view.layer.addSublayer(layer)
        preview = layer

        // Rahmen in der Mitte
        let frame = UIView()
        frame.layer.borderColor = UIColor(red: 34 / 255, green: 211 / 255, blue: 238 / 255, alpha: 1).cgColor
        frame.layer.borderWidth = 3
        frame.layer.cornerRadius = 18
        frame.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(frame)

        let title = UILabel()
        title.text = titleText
        title.textColor = .white
        title.font = .systemFont(ofSize: 20, weight: .bold)
        title.textAlignment = .center
        title.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(title)

        let hint = UILabel()
        hint.text = "Halte die Kamera auf den Code deines Partners."
        hint.textColor = UIColor(white: 1, alpha: 0.85)
        hint.font = .systemFont(ofSize: 15)
        hint.numberOfLines = 0
        hint.textAlignment = .center
        hint.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(hint)

        let cancel = UIButton(type: .system)
        cancel.setTitle("Abbrechen", for: .normal)
        cancel.titleLabel?.font = .systemFont(ofSize: 17, weight: .semibold)
        cancel.setTitleColor(.white, for: .normal)
        cancel.backgroundColor = UIColor(white: 1, alpha: 0.15)
        cancel.layer.cornerRadius = 14
        cancel.translatesAutoresizingMaskIntoConstraints = false
        cancel.addTarget(self, action: #selector(cancelTapped), for: .touchUpInside)
        view.addSubview(cancel)

        let g = view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            title.topAnchor.constraint(equalTo: g.topAnchor, constant: 20),
            title.leadingAnchor.constraint(equalTo: g.leadingAnchor, constant: 20),
            title.trailingAnchor.constraint(equalTo: g.trailingAnchor, constant: -20),
            frame.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            frame.centerYAnchor.constraint(equalTo: view.centerYAnchor),
            frame.widthAnchor.constraint(equalTo: view.widthAnchor, multiplier: 0.7),
            frame.heightAnchor.constraint(equalTo: frame.widthAnchor),
            hint.topAnchor.constraint(equalTo: frame.bottomAnchor, constant: 24),
            hint.leadingAnchor.constraint(equalTo: g.leadingAnchor, constant: 24),
            hint.trailingAnchor.constraint(equalTo: g.trailingAnchor, constant: -24),
            cancel.bottomAnchor.constraint(equalTo: g.bottomAnchor, constant: -24),
            cancel.leadingAnchor.constraint(equalTo: g.leadingAnchor, constant: 24),
            cancel.trailingAnchor.constraint(equalTo: g.trailingAnchor, constant: -24),
            cancel.heightAnchor.constraint(equalToConstant: 52)
        ])

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in self?.session.startRunning() }
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        // Fehler erst melden, wenn die Ansicht fertig eingeblendet ist (sonst klappt das Schließen nicht).
        if let e = setupError { finish(nil, e) }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview?.frame = view.bounds
    }

    @objc private func cancelTapped() { finish(nil, nil) }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput metadataObjects: [AVMetadataObject], from connection: AVCaptureConnection) {
        guard !finished,
              let obj = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
              obj.type == .qr, let text = obj.stringValue, !text.isEmpty else { return }
        finish(text, nil)
    }

    private func finish(_ text: String?, _ error: String?) {
        guard !finished else { return }
        finished = true
        let s = session
        DispatchQueue.global(qos: .userInitiated).async { if s.isRunning { s.stopRunning() } }
        let done = onDone
        if presentingViewController != nil {
            dismiss(animated: true) { done(text, error) }
        } else {
            DispatchQueue.main.async { done(text, error) }
        }
    }
}
