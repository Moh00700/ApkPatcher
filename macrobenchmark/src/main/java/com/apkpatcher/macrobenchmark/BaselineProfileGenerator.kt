package com.apkpatcher.macrobenchmark

import androidx.benchmark.macro.MacrobenchmarkRule
import androidx.benchmark.macro.StartupMode
import androidx.benchmark.macro.StartupTimingMetric
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Generates the release baseline profile by cold-starting the app
 * repeatedly. Run on a device/emulator (API 28+) with:
 *   ./gradlew :macrobenchmark:generateReleaseBaselineProfile
 * The generated profile is written into
 * app/src/release/generated/baselineProfiles/ and packaged into the
 * release APK; the hand-authored app/src/main/baseline-prof.txt is
 * the fallback until then.
 */
@RunWith(AndroidJUnit4::class)
class BaselineProfileGenerator {

    @get:Rule
    val benchmarkRule = MacrobenchmarkRule()

    @Test
    fun generate() = benchmarkRule.measureRepeated(
        packageName = "com.apkpatcher",
        metrics = listOf(StartupTimingMetric()),
        iteration = 10,
        startupMode = StartupMode.COLD
    ) {
        pressHome()
        startActivityAndWait()
    }
}
