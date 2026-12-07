import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "revenant.app"
    compileSdk = 35
    defaultConfig {
        applicationId = "site.vishwaksai.revenant"
        minSdk = 30          // fingerprint-or-PIN prompts need Android 11+
        targetSdk = 35
        versionCode = 4
        versionName = "0.5.0"
    }
    // Release signing. Locally: android/keystore.properties (git-ignored).
    // In GitHub Actions: the ANDROID_* secrets. Without either, only debug builds work.
    val ks = Properties().apply {
        rootProject.file("keystore.properties").takeIf { it.exists() }?.inputStream()?.use { load(it) }
    }
    fun secret(name: String, env: String) = ks.getProperty(name) ?: System.getenv(env)
    signingConfigs {
        create("release") {
            secret("storeFile", "ANDROID_KEYSTORE_PATH")?.let { storeFile = rootProject.file(it) }
            storePassword = secret("storePassword", "ANDROID_KEYSTORE_PASSWORD")
            keyAlias = secret("keyAlias", "ANDROID_KEY_ALIAS")
            keyPassword = secret("keyPassword", "ANDROID_KEY_PASSWORD")
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("release").takeIf { it.storeFile?.exists() == true }
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { compose = true }
}

dependencies {
    implementation(project(":protocol"))
    implementation("org.bouncycastle:bcprov-jdk18on:1.79")
    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.fragment:fragment-ktx:1.8.5")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
    implementation("androidx.work:work-runtime-ktx:2.10.0")
}
