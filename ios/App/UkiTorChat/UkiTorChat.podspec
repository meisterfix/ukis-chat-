Pod::Spec.new do |s|
  s.name = 'UkiTorChat'
  s.version = '0.1.0'
  s.summary = 'Tor-Transport und Hilfsfunktionen der App (nur lokal, wird nicht veröffentlicht).'
  s.license = { :type => 'Proprietary', :text => 'Nur für diese App.' }
  s.homepage = 'https://github.com/meisterfix/ukis-chat-'
  s.author = 'UKI CHAT'
  s.source = { :path => '.' }
  s.source_files = 'Sources/**/*.swift'
  s.ios.deployment_target = '15.0'
  s.swift_version = '5.9'
  s.dependency 'Capacitor'
  s.dependency 'Tor', '~> 409.15'
  # Selbsttest nur in Debug-Bauten (Simulator), nie in der installierbaren Version
  s.pod_target_xcconfig = { 'SWIFT_ACTIVE_COMPILATION_CONDITIONS[config=Debug]' => '$(inherited) DEBUG' }
  s.frameworks = 'Network', 'UserNotifications', 'WebKit', 'AVFoundation'
end
