#
# To learn more about a Podspec see http://guides.cocoapods.org/syntax/podspec.html
#
Pod::Spec.new do |s|
  s.name             = 'enhanced_secure_storage_darwin'
  s.version          = '1.0.0-beta.1'
  s.summary          = 'A Flutter plugin to store data in secure storage.'
  s.description      = <<-DESC
A Flutter plugin to store data in secure storage.
                       DESC
  s.homepage         = 'https://github.com/Hamza-Shewa/flutter_secure_storage'
  s.license          = { :file => '../LICENSE' }
  s.author           = 'The enhanced_secure_storage contributors'
  s.source           = { :path => '.' }
  s.source_files = 'enhanced_secure_storage_darwin/Sources/enhanced_secure_storage_darwin/**/*.swift'
  s.ios.dependency 'Flutter'
  s.osx.dependency 'FlutterMacOS'
  s.ios.deployment_target = '13.0'
  s.osx.deployment_target = '10.14'
  # Flutter.framework does not contain a i386 slice.
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES', 'EXCLUDED_ARCHS[sdk=iphonesimulator*]' => 'i386' }
  s.swift_version = '5.0'
  s.resource_bundles = {'enhanced_secure_storage_darwin_privacy' => ['enhanced_secure_storage_darwin/Sources/enhanced_secure_storage_darwin/Resources/PrivacyInfo.xcprivacy']}
end
