# ReX VPN — R8 / ProGuard
# App code is obfuscated; the pieces below are reached by JNI, reflection or class-name
# strings, so they must be kept or the app crashes at runtime.

# --- Xray core (Go AAR: JNI across the Java<->Go boundary) ---
-keep class libv2ray.** { *; }
-keep class go.** { *; }
-dontwarn libv2ray.**
-dontwarn go.**

# --- JSch (mwiede): loads crypto/kex/cipher classes by name from config strings,
#     and ReX VPN sets the SSH window via reflection on com.jcraft.jsch.Channel ---
-keep class com.jcraft.jsch.** { *; }
-dontwarn com.jcraft.jsch.**
# Optional JSch backends we don't ship (BouncyCastle etc.)
-dontwarn org.bouncycastle.**
-dontwarn org.apache.**
-dontwarn javax.**
-dontwarn org.ietf.**
-dontwarn com.sun.**

# --- BuildConfig fields read by Lock.kt (signature fingerprint / lock key) ---
-keep class com.rex.vpn.BuildConfig {
    public static final java.lang.String SIG;
}

# --- Kotlin / AndroidX keep their own consumer rules; silence stray warnings ---
-dontwarn kotlin.**
-dontwarn kotlinx.**

# Keep annotations and signatures (reflection, generics)
-keepattributes Signature,InnerClasses,EnclosingMethod,*Annotation*

# Stronger obfuscation (release mapping file is never published with the APK):
-allowaccessmodification
-renamesourcefileattribute SourceFile
-keepattributes !SourceFile,!LineNumberTable

# Framework classes reached via Class.forName (android.os.SystemProperties) are
# system classes and don't need keep rules.
