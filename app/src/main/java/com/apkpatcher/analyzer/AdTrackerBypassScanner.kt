package com.apkpatcher.analyzer

import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.jf.dexlib2.iface.DexFile
import java.io.File

/**
 * Finds ad-network and telemetry SDK entry points *inside the bundled
 * library dex* (AdMob, AppLovin MAX, Unity Ads, IronSource/LevelPlay,
 * Facebook Audience Network, Firebase Analytics/Crashlytics, Mixpanel,
 * Amplitude, Segment, Adjust, AppsFlyer) and reports them as patchable
 * [AnalysisResult.Type.TRACKER_CALL] findings. The existing patcher
 * strategy for that type replaces void bodies with `return-void`, which
 * auto-stubs `loadAd` / `load` / `show` / `initialize` / event-logging
 * calls at the SDK source so every app call site is covered at once.
 *
 * Only concrete void methods are reported: constructors (must call super)
 * and non-void factory/accessor methods (`getInstance`, `initializeSdk`
 * returning the SDK handle, …) are deliberately left alone, since
 * returning null/wrong types from them would crash callers.
 */
object AdTrackerBypassScanner {

    private data class Group(
        val label: String,
        val packagePrefix: String,
        val classes: Set<String>,
        val methods: Set<String>
    )

    private val GROUPS = listOf(
        Group(
            "AdMob",
            "Lcom/google/android/gms/ads/",
            setOf("AdView", "InterstitialAd", "RewardedAd", "RewardedInterstitialAd", "MobileAds"),
            setOf("loadAd", "load", "show", "initialize")
        ),
        Group(
            "AppLovin MAX",
            "Lcom/applovin/",
            setOf("MaxAdView", "MaxInterstitialAd", "MaxRewardedAd", "MaxNativeAdView"),
            setOf("loadAd", "showAd", "showRewardedAd", "loadNativeAd", "showNativeAd")
        ),
        Group(
            "Unity Ads",
            "Lcom/unity3d/ads/",
            setOf("UnityAds", "Advertisement"),
            setOf("initialize", "load", "show")
        ),
        Group(
            "IronSource LevelPlay",
            "Lcom/ironsource/",
            setOf("IronSource", "LevelPlay"),
            setOf(
                "init", "loadInterstitial", "showInterstitial",
                "loadRewardedVideo", "showRewardedVideo",
                "loadOfferwall", "showOfferwall", "loadBanner", "showBanner"
            )
        ),
        Group(
            "Facebook Audience Network",
            "Lcom/facebook/ads/",
            setOf("AdView", "InterstitialAd", "RewardedVideoAd", "AudienceNetworkAds"),
            setOf("loadAd", "show", "initialize")
        ),
        Group(
            "Firebase Analytics",
            "Lcom/google/firebase/analytics/",
            setOf("FirebaseAnalytics"),
            setOf("logEvent", "setAnalyticsCollectionEnabled")
        ),
        Group(
            "Firebase Crashlytics",
            "Lcom/google/firebase/crashlytics/",
            setOf("FirebaseCrashlytics"),
            setOf("setCrashlyticsCollectionEnabled")
        ),
        Group(
            "Mixpanel",
            "Lcom/mixpanel/android/mp/mixpanel/",
            setOf("MixpanelAPI"),
            setOf("track", "optOutTracking", "optInTracking")
        ),
        Group(
            "Amplitude",
            "Lcom/amplitude/api/",
            setOf("Amplitude"),
            setOf("logEvent")
        ),
        Group(
            "Segment",
            "Lcom/segment/analytics/",
            setOf("Analytics"),
            setOf("track", "identify", "group", "alias", "screen")
        ),
        Group(
            "Adjust",
            "Lcom/adjust/sdk/",
            setOf("Adjust"),
            setOf("trackEvent")
        ),
        Group(
            "AppsFlyer",
            "Lcom/appsflyer/",
            setOf("AppsFlyerLib"),
            setOf("init", "start", "logEvent")
        ),
        Group(
            "Vungle (Liftoff)",
            "Lcom/vungle/ads/",
            setOf("VungleAds", "InterstitialAd", "RewardedAd"),
            setOf("init", "loadAd", "playAd")
        ),
        Group(
            "Chartboost",
            "Lcom/chartboost/sdk/",
            setOf("Chartboost", "InterstitialAd", "RewardedAd"),
            setOf("startWithAppId", "showInterstitial", "showRewarded")
        ),
        Group(
            "InMobi",
            "Lcom/inmobi/ads/",
            setOf("InMobiSdk", "InterstitialAd", "Rewarded"),
            setOf("init", "load", "show")
        ),
        Group(
            "Tapjoy",
            "Lcom/tapjoy/",
            setOf("TapjoySDK", "TapjoyConnect", "TJPlacement"),
            setOf("sdkInitialize", "connect", "showContent", "requestContent")
        ),
        Group(
            "AdColony",
            "Lcom/jirbo/adcolony/",
            setOf("AdColony", "AdColonyInterstitial", "AdColonyAd"),
            setOf("configure", "show")
        ),
        Group(
            "MoPub",
            "Lcom/mopub/mobileads/",
            setOf("MoPubInterstitial", "MoPubRewardedInterstitial", "MoPubView"),
            setOf("load", "showInterstitial", "show")
        ),
        Group(
            "Mintegral",
            "Lcom/mbridge/msdk/",
            setOf("MBRewardVideoHandler", "MBInterstitialHandler"),
            setOf("load", "show")
        ),
        Group(
            "Pangle",
            "Lcom/bytedance/sdk/openadsdk/",
            setOf("TTAdNative", "TTAdManager"),
            setOf("loadBannerAd", "loadRewardedVideo", "loadInterstitialAd", "loadNativeAd", "loadSplashAd")
        ),
        Group(
            "Moloco",
            "Lcom/moloco/sdk/",
            setOf("Moloco"),
            setOf("initialize")
        ),
        Group(
            "BidMachine",
            "Lio/bidmachine/",
            setOf("BidMachine", "InterstitialAd"),
            setOf("initialize", "load", "show")
        )
        // Google UMP (com.google.android.ump) is deliberately absent:
        // neutralizing requestConsentInfoUpdate/showPrivacyOptionsForm would
        // strand the consent callback the app is waiting on.
    )

    data class Match(
        val vendor: String,
        val classType: String,
        val methodName: String,
        val params: List<String>,
        val returnType: String
    ) {
        val signature: String =
            "$classType->$methodName(${params.joinToString("")})$returnType"
        val dottedClass: String =
            classType.replace('/', '.').removePrefix("L").removeSuffix(";")
    }

    /** All stubbable SDK methods declared in [dex]. */
    fun matches(dex: DexFile): List<Match> {
        val classes = try {
            dex.classes.toList()
        } catch (_: Throwable) {
            return emptyList()
        }
        val out = ArrayList<Match>()
        for (cls in classes) {
            val type = cls.type
            val group = GROUPS.firstOrNull { type.startsWith(it.packagePrefix) } ?: continue
            val simpleName = type.substringAfterLast('/').removeSuffix(";").substringBefore('$')
            if (simpleName !in group.classes) continue
            for (method in cls.methods) {
                val name = method.name
                if (name == "<init>" || name == "<clinit>") continue
                if (name !in group.methods) continue
                if (method.returnType.toString() != "V") continue
                val hasImpl = try {
                    method.implementation != null
                } catch (_: Throwable) {
                    false
                }
                if (!hasImpl) continue
                out.add(
                    Match(
                        vendor = group.label,
                        classType = type,
                        methodName = name,
                        params = method.parameterTypes.map { it.toString() },
                        returnType = "V"
                    )
                )
            }
        }
        return out
    }

    suspend fun scan(apks: List<File>): List<AnalysisResult> = withContext(Dispatchers.IO) {
        val out = LinkedHashMap<String, AnalysisResult>()
        for (apk in apks) {
            try {
                forEachDexEntry(apk, tag = "AdTrackerBypass") { dex ->
                    for (match in matches(dex)) {
                        val finding = findingFor(match, apk.name)
                        out.putIfAbsent(finding.methodSignature, finding)
                    }
                    false
                }
            } catch (t: Throwable) {
                if (t is kotlinx.coroutines.CancellationException) throw t
                Log.w("AdTrackerBypass", "scan failed for ${apk.name}", t)
            }
        }
        out.values.toList()
    }

    private fun findingFor(match: Match, sourceApkName: String): AnalysisResult {
        val hasCallback = match.params.any { it.contains("Callback") || it.contains("Listener") }
        val steps = ArrayList<String>()
        steps.add(
            "${match.vendor} SDK method ${match.signature} will be auto-stubbed " +
                "(body replaced with return-void), so this ad/telemetry call becomes a no-op."
        )
        if (hasCallback) {
            steps.add(
                "This method takes a callback/listener parameter: after stubbing, the callback " +
                    "never fires. That is the standard ad-removal behavior, but an app that waits " +
                    "on the callback to continue its flow may stall — deselect this finding if so."
            )
        }
        if (match.vendor.contains("Analytics") || match.vendor in
            setOf("Mixpanel", "Amplitude", "Segment", "Adjust", "AppsFlyer", "Firebase Crashlytics")
        ) {
            steps.add(
                "Telemetry/events from this SDK stop here; app functionality is unaffected. " +
                    "Crash reporting (Crashlytics) is limited to collection toggles — native " +
                    "crash uploaders in .so files are not affected by dex stubbing."
            )
        }
        return AnalysisResult(
            type = AnalysisResult.Type.TRACKER_CALL,
            location = "${match.dottedClass}.${match.methodName}",
            method = match.methodName,
            confidence = 95,
            description = "${match.vendor} SDK call ${match.dottedClass}.${match.methodName}() " +
                "auto-stubs to a no-op (return-void), removing this ad/telemetry entry point at " +
                "the SDK source.",
            patchHint = "Replace ${match.methodName}() with return-void in ${match.vendor}.",
            className = match.dottedClass,
            classType = match.classType,
            methodSignature = match.signature,
            returnType = match.returnType,
            steps = steps,
            patchable = true,
            autoSelect = true,
            sdkName = match.vendor,
            evidence = listOf(
                "vendor: ${match.vendor}",
                "signature: ${match.signature}",
                "stub: body -> return-void"
            ),
            sourceApkName = sourceApkName
        )
    }
}
