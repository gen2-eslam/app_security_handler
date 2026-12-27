#
# To learn more about a Podspec see http://guides.cocoapods.org/syntax/podspec.html.
# Run `pod lib lint app_security_handler.podspec` to validate before publishing.
#
Pod::Spec.new do |s|
  s.name             = 'app_security_handler'
  s.version          = '1.4.0'
  s.summary          = 'Runtime security checks for Flutter apps.'
  s.description      = <<-DESC
Finds jailbroken devices, hooks and changed apps, and protects sensitive screens.
                       DESC
  s.homepage         = 'https://github.com/gen2-eslam/app_security_handler'
  s.license          = { :type => 'MPL-2.0', :file => '../LICENSE' }
  s.author           = 'gen2-eslam'
  s.source           = { :path => '.' }
  s.source_files = 'app_security_handler/Sources/**/*.{swift,h,c}'
  s.public_header_files = 'app_security_handler/Sources/app_security_handler_native/include/*.h'
  s.dependency 'Flutter'
  s.platform = :ios, '18.0'

  # Flutter.framework does not contain a i386 slice.
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES', 'EXCLUDED_ARCHS[sdk=iphonesimulator*]' => 'i386' }
  s.swift_version = '5.0'

  # If your plugin requires a privacy manifest, for example if it uses any
  # required reason APIs, update the PrivacyInfo.xcprivacy file to describe your
  # plugin's privacy impact, and then uncomment this line. For more information,
  # see https://developer.apple.com/documentation/bundleresources/privacy_manifest_files
  # s.resource_bundles = {'app_security_handler_privacy' => ['app_security_handler/Sources/app_security_handler/PrivacyInfo.xcprivacy']}
end
