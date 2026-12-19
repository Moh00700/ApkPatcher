plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.kapt)
    alias(libs.plugins.hilt)
}

// Release signing defaults to the bundled public test key (the same identity the
// app uses at runtime), so CI release builds install as updates over each other.
// For a private store release, override these with repository secrets:
// RELEASE_STORE_FILE, RELEASE_STORE_PASSWORD, RELEASE_KEY_ALIAS, RELEASE_KEY_PASSWORD.
val releaseStoreFile = System.getenv("RELEASE_STORE_FILE")
    ?.takeIf { it.isNotBlank() }
    ?.let { rootProject.file(it) }
    ?: rootProject.file("keystore/apkpatcher.p12")
val releaseStorePassword = System.getenv("RELEASE_STORE_PASSWORD")
    ?.takeIf { it.isNotBlank() } ?: "apkpatcher123"
val releaseKeyAlias = System.getenv("RELEASE_KEY_ALIAS")
    ?.takeIf { it.isNotBlank() } ?: "apkpatcher"
val releaseKeyPassword = System.getenv("RELEASE_KEY_PASSWORD")
    ?.takeIf { it.isNotBlank() } ?: "apkpatcher123"

android {
    namespace = "com.apkpatcher"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.apkpatcher"
        minSdk = 26
        targetSdk = 34
        versionCode = System.getenv("VERSION_CODE")?.toIntOrNull() ?: 2
        versionName = System.getenv("VERSION_NAME")?.takeIf { it.isNotBlank() } ?: "1.1"
    }

    signingConfigs {
        create("release") {
            storeFile = releaseStoreFile
            storePassword = releaseStorePassword
            keyAlias = releaseKeyAlias
            keyPassword = releaseKeyPassword
            storeType = "PKCS12"
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("release")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { compose = true }
    composeOptions {
        kotlinCompilerExtensionVersion = "1.5.11"
    }
}

kapt { correctErrorTypes = true }

dependencies {
    val composeBom = platform(libs.androidx.compose.bom)
    implementation(composeBom)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.ui)
    implementation(libs.androidx.material3)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.room.runtime)
    implementation("androidx.room:room-ktx:2.6.1")
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.dexlib2)
    implementation(libs.hilt.android)
    implementation(libs.gson)
    implementation("com.squareup.okio:okio:3.9.0")
    implementation("com.android.tools.build:apksig:8.4.0")
    testImplementation(libs.junit)
    // REMOVED: axml dependency
    kapt("androidx.room:room-compiler:2.6.1")
    kapt("com.google.dagger:hilt-compiler:2.48")
}
