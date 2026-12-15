plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// The app version. Bump it (and add a section to CHANGES.md) for every release:
// a push to main with a version that has no GitHub release yet publishes one.
val appVersion = "1.0.0"

// Goes up by exactly 1 with every release.
val appVersionCode = 10000

// The network engine (native/, Go) is built with the NDK into this folder.
val nativeOut = layout.buildDirectory.dir("jniLibs")

android {
    namespace = "com.polemarxos.aspida"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.polemarxos.aspida"
        // Matching connections to apps (ConnectivityManager.getConnectionOwnerUid) needs Android 10.
        minSdk = 29
        targetSdk = 35
        versionCode = appVersionCode
        versionName = appVersion
    }

    signingConfigs {
        create("release") {
            // CI can supply its own key through secrets (see README); otherwise the key in keystore/ is used,
            // so every build is signed with the same key and updates install over the old version.
            val ksFile = System.getenv("SIGNING_KEYSTORE_FILE")?.takeIf { it.isNotBlank() }
            storeFile = if (ksFile != null) file(ksFile) else rootProject.file("keystore/release.jks")
            storePassword = System.getenv("SIGNING_STORE_PASSWORD")?.takeIf { it.isNotBlank() } ?: "aspida-release"
            keyAlias = System.getenv("SIGNING_KEY_ALIAS")?.takeIf { it.isNotBlank() } ?: "aspida"
            keyPassword = System.getenv("SIGNING_KEY_PASSWORD")?.takeIf { it.isNotBlank() } ?: "aspida-release"
        }
    }

    buildTypes {
        release {
            // Shrinking keeps the APK small (the icon set alone is tens of MB otherwise).
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.getByName("release")
        }
        debug {
            signingConfig = signingConfigs.getByName("release")
        }
    }

    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "armeabi-v7a", "x86_64")
            isUniversalApk = true
        }
    }

    sourceSets["main"].jniLibs.srcDir(nativeOut)

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

// Builds libaspida.so for every ABI with Go and the NDK (see native/build.sh).
val buildNative by tasks.registering(Exec::class) {
    val dir = rootProject.file("native")
    inputs.files(fileTree(dir) { include("**/*.go", "*.c", "go.mod", "go.sum", "build.sh"); exclude("**/*_test.go") })
    outputs.dir(nativeOut)
    workingDir = dir
    val sdk = android.sdkDirectory.absolutePath
    environment("ANDROID_HOME", sdk)
    commandLine("bash", "build.sh", nativeOut.get().asFile.absolutePath)
}
tasks.named("preBuild") { dependsOn(buildNative) }

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2025.10.01")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.9.4")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.4")
    implementation("androidx.core:core-ktx:1.16.0")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
