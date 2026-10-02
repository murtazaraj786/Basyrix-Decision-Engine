plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.basyrix.spyshield"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.basyrix.spyshield"
        minSdk = 26
        targetSdk = 35
        // CI passes the run number so every release installs over the previous one.
        versionCode = (project.findProperty("spyshieldVersionCode") as String?)?.toInt() ?: 1
        versionName = (project.findProperty("spyshieldVersionName") as String?) ?: "1.0.0"
        // Where scans are sent. Override per build: ./gradlew assembleRelease -PspyshieldBaseUrl=https://...
        buildConfigField("String", "BASE_URL", "\"${project.findProperty("spyshieldBaseUrl") ?: "https://spyshield.basyrix.com"}\"")
    }

    buildFeatures { buildConfig = true }

    // Release signing comes only from the environment (the release workflow decodes the keystore
    // from GitHub secrets into a temp file). Nothing secret is ever committed. Without these,
    // assembleRelease produces an unsigned APK rather than failing a local build.
    val keystorePath = System.getenv("SPYSHIELD_KEYSTORE")
    signingConfigs {
        if (keystorePath != null) {
            create("release") {
                storeFile = file(keystorePath)
                storePassword = System.getenv("SPYSHIELD_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("SPYSHIELD_KEY_ALIAS")
                keyPassword = System.getenv("SPYSHIELD_KEY_PASSWORD")
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        release {
            if (keystorePath != null) signingConfig = signingConfigs.getByName("release")
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }

    testOptions { unitTests.isReturnDefaultValues = true }
}

dependencies {
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
