pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()   // <-- MUST be present
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}
rootProject.name = "ApkPatcher"
include(":app")
include(":macrobenchmark")
