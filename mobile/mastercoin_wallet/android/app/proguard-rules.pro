# Mastercoin wallet: keep the app entry point and Flutter/JNI surfaces R8 cannot see referenced.
-keep class org.mastercoin.mastercoin_wallet.** { *; }
-keep class org.mastercoin.mastercoin_wallet.MainActivity { *; }

# Flutter embedding, platform channels and generated plugin registration.
-keep class io.flutter.** { *; }
-keep class io.flutter.embedding.** { *; }
-keep class io.flutter.plugin.** { *; }
-keep class io.flutter.plugins.GeneratedPluginRegistrant { *; }
-dontwarn io.flutter.**

# Native methods reached from JNI / dart:ffi.
-keepclasseswithmembernames class * {
    native <methods>;
}
