pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        maven("https://jitpack.io")
    }
}

rootProject.name = "MapleSU"

include(":app", ":image-core", ":installer-core")
include(":libsu-service")
project(":libsu-service").projectDir = file("../third_party/libsu-service")

include(":maplesu-client", ":maplesu-consumer")
project(":maplesu-client").projectDir = file("client")
project(":maplesu-consumer").projectDir = file("consumer")
