# Keep the class and JNI method name stable: Rust resolves this exact exported symbol.
-keep class com.safescan.apkguard.RustScanner { *; }
-keepclasseswithmembernames class * { native <methods>; }
