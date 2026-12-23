import java.security.SecureRandom

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val vc = (System.getenv("RX_VC") ?: "1").toInt()

android {
    namespace = "com.rex.vpn"
    compileSdk = 35
    defaultConfig {
        applicationId = "com.rex.vpn"
        minSdk = 26
        targetSdk = 35
        versionCode = 100 + vc
        versionName = System.getenv("RX_VN") ?: "0.1.$vc"
        // Lock secret split into two masked halves (no plain copy in the APK).
        // No secret (test / local build): a random one-off key, never a known built-in one.
        val lockBytes = (System.getenv("RX_LOCK") ?: ByteArray(32).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }).toByteArray(Charsets.UTF_8)
        val mask = ByteArray(lockBytes.size).also { SecureRandom().nextBytes(it) }
        fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
        buildConfigField("String", "LOCK_A", "\"" + hex(ByteArray(lockBytes.size) { i -> (lockBytes[i].toInt() xor mask[i].toInt()).toByte() }) + "\"")
        buildConfigField("String", "LOCK_B", "\"" + hex(mask) + "\"")
        buildConfigField("String", "SIG", "\"" + (System.getenv("RX_SIG") ?: "") + "\"")
        ndk { abiFilters += listOf("arm64-v8a") }
    }
    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a")
            isUniversalApk = false
        }
    }
    signingConfigs {
        create("rx") {
            val ks = System.getenv("RX_KS")
            if (ks != null) {
                storeFile = file(ks)
                storePassword = System.getenv("RX_PW")
                keyAlias = "rexvpn"
                keyPassword = System.getenv("RX_PW")
            }
            enableV1Signing = true
            enableV2Signing = true
            enableV3Signing = true
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            isDebuggable = false
            isJniDebuggable = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = if (System.getenv("RX_KS") != null) signingConfigs.getByName("rx") else signingConfigs.getByName("debug")
        }
    }
    buildFeatures { buildConfig = true }
    packaging { jniLibs { useLegacyPackaging = false } }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    lint {
        checkReleaseBuilds = false
        abortOnError = false
    }
}

dependencies {
    implementation(fileTree(mapOf("dir" to "libs", "include" to listOf("*.aar", "*.jar"))))
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.viewpager2:viewpager2:1.1.0")
    implementation("androidx.recyclerview:recyclerview:1.3.2")
    implementation("androidx.swiperefreshlayout:swiperefreshlayout:1.1.0")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
    implementation("com.github.mwiede:jsch:0.2.20")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
