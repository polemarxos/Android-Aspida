plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// The app version. Bump it (and add a section to CHANGES.md) for every release:
// a push to main with a version that has no GitHub release yet publishes one.
val appVersion = "1.6.5"

// Goes up by exactly 1 with every release.
val appVersionCode = 10039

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

    testOptions {
        unitTests.isIncludeAndroidResources = true
    }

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
    inputs.files(fileTree(dir) { include("**/*.go", "**/*.js", "engine/redirects/**", "*.c", "go.mod", "go.sum", "build.sh"); exclude("**/*_test.go") })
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
    // QR code scanning for WireGuard configurations
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
    // Store screenshots (run with -Pscreenshots, see README)
    testImplementation("org.robolectric:robolectric:4.18.1")
    testImplementation("io.github.takahirom.roborazzi:roborazzi:1.81.0")
    testImplementation("io.github.takahirom.roborazzi:roborazzi-compose:1.81.0")
    testImplementation("androidx.compose.ui:ui-test-junit4")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}

// The screenshot test is slow (it renders the real screens with Robolectric): only with -Pscreenshots.
tasks.withType<Test>().configureEach {
    // File names in UTF-8, as on Android (server names may be Greek).
    environment("LC_ALL", "C.UTF-8")
    jvmArgs("-Dsun.jnu.encoding=UTF-8", "-Dfile.encoding=UTF-8")
    if (!project.hasProperty("screenshots")) {
        exclude("**/StoreScreenshots*", "**/LayoutCheck*")
    } else {
        systemProperty("roborazzi.test.record", "true")
    }
    systemProperty("screenshots.dir", rootProject.file("store/screenshots").absolutePath)
    systemProperty("layout.dir", layout.buildDirectory.dir("layout").get().asFile.absolutePath)
}
