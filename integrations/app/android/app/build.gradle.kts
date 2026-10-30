plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

android {
    namespace = "in.itzmeanjan.zkcard"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        applicationId = "in.itzmeanjan.zkcard"
        minSdk = flutter.minSdkVersion
        targetSdk = flutter.targetSdkVersion
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    // A fixed key, so that a new APK installs over the old one and keeps the app's data.
    signingConfigs {
        val keystore = System.getenv("ZKCARD_KEYSTORE")?.let(::file)
        val passwordFile = System.getenv("ZKCARD_KEYSTORE_PASSWORD_FILE")?.let(::file)
        if (keystore == null || passwordFile == null || !keystore.isFile || !passwordFile.isFile) {
            throw GradleException(
                "Every build is signed by the app's key: set ZKCARD_KEYSTORE and " +
                    "ZKCARD_KEYSTORE_PASSWORD_FILE to its keystore and password file",
            )
        }
        create("zkcard") {
            storeFile = keystore
            storeType = "PKCS12"
            storePassword = passwordFile.readText().trim()
            keyAlias = "zkcard"
            // keytool's PKCS12 keystores share one password with their keys.
            keyPassword = storePassword
        }
    }

    // `all`, not `forEach`: Flutter adds its profile build type later.
    buildTypes.all {
        signingConfig = signingConfigs.getByName("zkcard")
    }
}

afterEvaluate {
    android.buildTypes.forEach {
        if (it.signingConfig?.name != "zkcard") {
            throw GradleException("Build type ${it.name} is not signed by the app's key")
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
