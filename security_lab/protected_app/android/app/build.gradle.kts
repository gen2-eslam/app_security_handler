import java.security.KeyStore
import java.security.MessageDigest
import java.util.Base64

plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

android {
    // Not that of the application: "protected" is a word of Java.
    namespace = "com.appsecurity.lab.target"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures { buildConfig = true }

    defaultConfig {
        applicationId = "com.appsecurity.lab.protected"
        minSdk = 30
        targetSdk = flutter.targetSdkVersion
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    val debugKey = signingConfigs.getByName("debug")

    buildTypes {
        release { signingConfig = debugKey }
        all {
            // The companion is signed with the same debug key, which differs on each computer.
            val certificate =
                KeyStore.getInstance(debugKey.storeFile!!, debugKey.storePassword!!.toCharArray())
                    .getCertificate(debugKey.keyAlias)
            val hash = MessageDigest.getInstance("SHA-256").digest(certificate.encoded)
            buildConfigField(
                "String",
                "COMPANION_CERTIFICATE",
                "\"${Base64.getEncoder().encodeToString(hash)}\"",
            )
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}
