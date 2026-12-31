package com.apkpatcher.analyzer

import kotlinx.coroutines.runBlocking
import org.jf.dexlib2.Opcode
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.builder.MutableMethodImplementation
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x
import org.jf.dexlib2.immutable.ImmutableClassDef
import org.jf.dexlib2.immutable.ImmutableMethod
import org.jf.dexlib2.writer.io.FileDataStore
import org.jf.dexlib2.writer.pool.DexPool
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class AdTrackerBypassScannerTest {

    private fun dexBytes(classes: List<ImmutableClassDef>): ByteArray {
        val tmp = File.createTempFile("ads-fixture", ".dex")
        try {
            val pool = DexPool(Opcodes.getDefault())
            classes.forEach { pool.internClass(it) }
            val store = FileDataStore(tmp)
            try {
                pool.writeTo(store)
            } finally {
                store.close()
            }
            return tmp.readBytes()
        } finally {
            tmp.delete()
        }
    }

    private fun writeApk(dir: File, name: String, entries: Map<String, ByteArray>): File {
        val apk = File(dir, name)
        ZipOutputStream(apk.outputStream()).use { zip ->
            entries.forEach { (path, bytes) ->
                zip.putNextEntry(ZipEntry(path))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
        return apk
    }

    private fun method(
        classType: String,
        name: String,
        params: List<String> = emptyList(),
        returnType: String = "V",
        access: Int = 0x1
    ): ImmutableMethod = ImmutableMethod(
        classType, name,
        params.map {
            org.jf.dexlib2.immutable.ImmutableMethodParameter(
                it, emptySet<org.jf.dexlib2.iface.Annotation>(), null
            )
        },
        returnType, access, emptySet(), emptySet(),
        MutableMethodImplementation(4).apply {
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }
    )

    private fun clazz(
        classType: String,
        methods: List<ImmutableMethod> = emptyList()
    ) = ImmutableClassDef(
        classType, 0x1, "Ljava/lang/Object;", emptyList(), null,
        emptySet(), emptyList(), methods
    )

    private fun fixtureClasses() = listOf(
        // AdMob
        clazz(
            "Lcom/google/android/gms/ads/AdView;",
            listOf(
                method(
                    "Lcom/google/android/gms/ads/AdView;", "<init>",
                    listOf("Landroid/content/Context;")
                ),
                method(
                    "Lcom/google/android/gms/ads/AdView;", "loadAd",
                    listOf("Lcom/google/android/gms/ads/AdRequest;")
                ),
                method(
                    "Lcom/google/android/gms/ads/AdView;", "getAdUnitId",
                    returnType = "Ljava/lang/String;"
                )
            )
        ),
        clazz(
            "Lcom/google/android/gms/ads/interstitial/InterstitialAd;",
            listOf(
                method(
                    "Lcom/google/android/gms/ads/interstitial/InterstitialAd;", "load",
                    listOf(
                        "Landroid/content/Context;",
                        "Ljava/lang/String;",
                        "Lcom/google/android/gms/ads/AdRequest;",
                        "Lcom/google/android/gms/ads/interstitial/InterstitialAdLoadCallback;"
                    ),
                    access = 0x9
                ),
                method("Lcom/google/android/gms/ads/interstitial/InterstitialAd;", "show")
            )
        ),
        clazz(
            "Lcom/google/android/gms/ads/MobileAds;",
            listOf(
                method(
                    "Lcom/google/android/gms/ads/MobileAds;", "initialize",
                    listOf(
                        "Landroid/content/Context;",
                        "Lcom/google/android/gms/ads/initialization/OnInitializationCompleteListener;"
                    ),
                    access = 0x9
                )
            )
        ),
        // AppLovin MAX
        clazz(
            "Lcom/applovin/mediation/ads/MaxInterstitialAd;",
            listOf(
                method("Lcom/applovin/mediation/ads/MaxInterstitialAd;", "loadAd"),
                method("Lcom/applovin/mediation/ads/MaxInterstitialAd;", "showAd")
            )
        ),
        clazz(
            "Lcom/applovin/mediation/ads/MaxAdView;",
            listOf(method("Lcom/applovin/mediation/ads/MaxAdView;", "loadAd"))
        ),
        // Unity Ads
        clazz(
            "Lcom/unity3d/ads/UnityAds;",
            listOf(
                method(
                    "Lcom/unity3d/ads/UnityAds;", "initialize",
                    listOf(
                        "Landroid/content/Context;",
                        "Ljava/lang/String;",
                        "Z",
                        "Lcom/unity3d/ads/IUnityAdsInitializationListener;"
                    ),
                    access = 0x9
                ),
                method(
                    "Lcom/unity3d/ads/UnityAds;", "load",
                    listOf("Ljava/lang/String;", "Lcom/unity3d/ads/LoadOptions;"),
                    access = 0x9
                ),
                method(
                    "Lcom/unity3d/ads/UnityAds;", "show",
                    listOf("Landroid/app/Activity;", "Ljava/lang/String;"),
                    access = 0x9
                )
            )
        ),
        // IronSource
        clazz(
            "Lcom/ironsource/mediationsdk/IronSource;",
            listOf(
                method(
                    "Lcom/ironsource/mediationsdk/IronSource;", "init",
                    listOf("Landroid/content/Context;", "Ljava/lang/String;"),
                    access = 0x9
                ),
                method(
                    "Lcom/ironsource/mediationsdk/IronSource;", "showInterstitial",
                    listOf("Ljava/lang/String;"),
                    access = 0x9
                )
            )
        ),
        // Facebook Audience Network
        clazz(
            "Lcom/facebook/ads/AdView;",
            listOf(method("Lcom/facebook/ads/AdView;", "loadAd"))
        ),
        clazz(
            "Lcom/facebook/ads/AudienceNetworkAds;",
            listOf(
                method(
                    "Lcom/facebook/ads/AudienceNetworkAds;", "initialize",
                    listOf("Landroid/content/Context;"),
                    access = 0x9
                )
            )
        ),
        // Telemetry
        clazz(
            "Lcom/google/firebase/analytics/FirebaseAnalytics;",
            listOf(
                method(
                    "Lcom/google/firebase/analytics/FirebaseAnalytics;", "logEvent",
                    listOf("Ljava/lang/String;", "Landroid/os/Bundle;"),
                    access = 0x9
                )
            )
        ),
        clazz(
            "Lcom/mixpanel/android/mp/mixpanel/MixpanelAPI;",
            listOf(
                method("Lcom/mixpanel/android/mp/mixpanel/MixpanelAPI;", "track", listOf("Ljava/lang/String;")),
                method(
                    "Lcom/mixpanel/android/mp/mixpanel/MixpanelAPI;", "track",
                    listOf("Ljava/lang/String;", "Lorg/json/JSONObject;")
                )
            )
        ),
        clazz(
            "Lcom/amplitude/api/Amplitude;",
            listOf(
                method(
                    "Lcom/amplitude/api/Amplitude;", "logEvent",
                    listOf("Ljava/lang/String;")
                )
            )
        ),
        clazz(
            "Lcom/segment/analytics/Analytics;",
            listOf(
                method(
                    "Lcom/segment/analytics/Analytics;", "track",
                    listOf("Ljava/lang/String;")
                )
            )
        ),
        clazz(
            "Lcom/adjust/sdk/Adjust;",
            listOf(
                method(
                    "Lcom/adjust/sdk/Adjust;", "trackEvent",
                    listOf("Lcom/adjust/sdk/AdjustEvent;"),
                    access = 0x9
                )
            )
        ),
        clazz(
            "Lcom/appsflyer/AppsFlyerLib;",
            listOf(
                method(
                    "Lcom/appsflyer/AppsFlyerLib;", "init",
                    listOf("Ljava/lang/String;", "Lcom/appsflyer/AppsFlyerConversionListener;"),
                    access = 0x9
                ),
                method(
                    "Lcom/appsflyer/AppsFlyerLib;", "start",
                    listOf("Landroid/content/Context;"),
                    access = 0x9
                )
            )
        ),
        // Negative: app-own lookalike must not match.
        clazz(
            "Ltest/app/MyAds;",
            listOf(method("Ltest/app/MyAds;", "loadAd"))
        )
    )

    @Test
    fun scanStubsEveryAdAndTelemetrySdkEntryPoint() = runBlocking {
        val dir = Files.createTempDirectory("ads-scan").toFile()
        try {
            val apk = writeApk(
                dir, "base.apk",
                mapOf("classes.dex" to dexBytes(fixtureClasses()))
            )
            val findings = AdTrackerBypassScanner.scan(listOf(apk))
            val bySignature = findings.associateBy { it.methodSignature }

            val expected = setOf(
                "Lcom/google/android/gms/ads/AdView;->loadAd(Lcom/google/android/gms/ads/AdRequest;)V",
                "Lcom/google/android/gms/ads/interstitial/InterstitialAd;->load(Landroid/content/Context;Ljava/lang/String;Lcom/google/android/gms/ads/AdRequest;Lcom/google/android/gms/ads/interstitial/InterstitialAdLoadCallback;)V",
                "Lcom/google/android/gms/ads/interstitial/InterstitialAd;->show()V",
                "Lcom/google/android/gms/ads/MobileAds;->initialize(Landroid/content/Context;Lcom/google/android/gms/ads/initialization/OnInitializationCompleteListener;)V",
                "Lcom/applovin/mediation/ads/MaxInterstitialAd;->loadAd()V",
                "Lcom/applovin/mediation/ads/MaxInterstitialAd;->showAd()V",
                "Lcom/applovin/mediation/ads/MaxAdView;->loadAd()V",
                "Lcom/unity3d/ads/UnityAds;->initialize(Landroid/content/Context;Ljava/lang/String;ZLcom/unity3d/ads/IUnityAdsInitializationListener;)V",
                "Lcom/unity3d/ads/UnityAds;->load(Ljava/lang/String;Lcom/unity3d/ads/LoadOptions;)V",
                "Lcom/unity3d/ads/UnityAds;->show(Landroid/app/Activity;Ljava/lang/String;)V",
                "Lcom/ironsource/mediationsdk/IronSource;->init(Landroid/content/Context;Ljava/lang/String;)V",
                "Lcom/ironsource/mediationsdk/IronSource;->showInterstitial(Ljava/lang/String;)V",
                "Lcom/facebook/ads/AdView;->loadAd()V",
                "Lcom/facebook/ads/AudienceNetworkAds;->initialize(Landroid/content/Context;)V",
                "Lcom/google/firebase/analytics/FirebaseAnalytics;->logEvent(Ljava/lang/String;Landroid/os/Bundle;)V",
                "Lcom/mixpanel/android/mp/mixpanel/MixpanelAPI;->track(Ljava/lang/String;)V",
                "Lcom/mixpanel/android/mp/mixpanel/MixpanelAPI;->track(Ljava/lang/String;Lorg/json/JSONObject;)V",
                "Lcom/amplitude/api/Amplitude;->logEvent(Ljava/lang/String;)V",
                "Lcom/segment/analytics/Analytics;->track(Ljava/lang/String;)V",
                "Lcom/adjust/sdk/Adjust;->trackEvent(Lcom/adjust/sdk/AdjustEvent;)V",
                "Lcom/appsflyer/AppsFlyerLib;->init(Ljava/lang/String;Lcom/appsflyer/AppsFlyerConversionListener;)V",
                "Lcom/appsflyer/AppsFlyerLib;->start(Landroid/content/Context;)V"
            )
            for (sig in expected) {
                val finding = bySignature[sig]
                assertNotNull("missing stub finding for $sig (got ${bySignature.keys})", finding)
                assertEquals(AnalysisResult.Type.TRACKER_CALL, finding!!.type)
                assertTrue("must be patchable: $sig", finding.patchable)
            }

            assertTrue(
                "app-own lookalike must not match: ${bySignature.keys}",
                bySignature.keys.none { it.startsWith("Ltest/app/") }
            )
            assertTrue(
                "non-void accessor must not match: ${bySignature.keys}",
                bySignature.keys.none { it.contains("getAdUnitId") }
            )
            assertTrue(
                "constructors must not match: ${bySignature.keys}",
                bySignature.keys.none { it.contains("<init>") }
            )

            assertEquals(
                "AdMob",
                bySignature["Lcom/google/android/gms/ads/AdView;->loadAd(Lcom/google/android/gms/ads/AdRequest;)V"]!!.sdkName
            )
            val interstitialLoad =
                bySignature["Lcom/google/android/gms/ads/interstitial/InterstitialAd;->load(Landroid/content/Context;Ljava/lang/String;Lcom/google/android/gms/ads/AdRequest;Lcom/google/android/gms/ads/interstitial/InterstitialAdLoadCallback;)V"]!!
            assertTrue(
                "callback caveat expected for load-with-callback: ${interstitialLoad.steps}",
                interstitialLoad.steps.any { it.contains("callback", ignoreCase = true) }
            )
        } finally {
            dir.deleteRecursively()
        }
    }
}
