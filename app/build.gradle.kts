plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.vegsh.vpn"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.vegsh.vpn"
        minSdk = 24
        targetSdk = 34
        versionCode = 30
        versionName = "1.2.9"

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a")
        }

        // The coexistence flavor replaces this with its own label.
        manifestPlaceholders["appLabel"] = "@string/app_name"
    }

    // The coexistence flavor keeps a distinct applicationId so this build can be
    // installed beside the released app. The namespace stays com.vegsh.vpn:
    // libvegshcore.so binds its JNI symbols to com.vegsh.vpn.core.NativeVpnCore.
    flavorDimensions += "distribution"
    productFlavors {
        create("standard") {
            dimension = "distribution"
        }
        create("coexist") {
            dimension = "distribution"
            applicationId = "com.vegsh.vpn.test"
            versionNameSuffix = "-test"
            manifestPlaceholders["appLabel"] = "@string/app_name_coexist"
        }
    }

    signingConfigs {
        create("release") {
            val ks = rootProject.file("vegsh-release.jks")
            if (ks.exists()) {
                storeFile = ks
                storePassword = System.getenv("VEGSH_STORE_PASSWORD")
                keyAlias = System.getenv("VEGSH_KEY_ALIAS") ?: "vegsh"
                keyPassword = System.getenv("VEGSH_KEY_PASSWORD") ?: storePassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            isShrinkResources = false
            val relSign = signingConfigs.findByName("release")
            if (relSign != null && rootProject.file("vegsh-release.jks").exists()) {
                signingConfig = relSign
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            isDebuggable = true
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        viewBinding = true
        buildConfig = true
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }
}

dependencies {
    testImplementation("junit:junit:4.13.2")
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.constraintlayout:constraintlayout:2.1.4")
    implementation("androidx.recyclerview:recyclerview:1.3.2")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.4")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("com.google.code.gson:gson:2.11.0")
    implementation("androidx.webkit:webkit:1.11.0")
}
