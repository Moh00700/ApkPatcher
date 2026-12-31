package com.apkpatcher.analyzer

// Detection pattern constants extracted from ApkAnalyzer (god-file split).
// Referenced unqualified from ApkAnalyzer, which also keeps the
// externally visible PREMIUM_FIELD / FEATURE_FLAG_* declarations.

internal val INSTALL_SOURCE_INFO_GETTERS = setOf(
        "getInstallingPackageName",
        "getInitiatingPackageName",
        "getOriginatingPackageName",
        "getOriginalInstallerPackageName",
        "getUpdateOwnerPackageName",
        "getPackageSource"
    )

internal val GENERIC_GATE_FIELD = Regex(
        "(?i)^(m_?|_)?(is|has)?_?(enabled|active|valid|unlocked|owned|full|granted)$"
    )

internal val GATE_NAME_HINT = Regex(
        "(?i)(premium|vip|\\bpro\\b|subscri|licen[cs]|purchas|unlock|paywall|" +
            "trial|entitle|billing|upgrade|access|feature|gate|entitled|active|hideads)"
    )

internal val TASK_STATE_NAME = Regex(
        "(?i)^(isRunning|isCancelled|isCanceled|isDone|isComplete|isCompleted|isFinished|isLoading|isBusy)$"
    )

internal val AD_SHOW_NAME = Regex("(?i)(show.*(ads|interstitial))")

internal val SIGNATURE_CHECK_NAME = Regex(
        "(?i)(signature|signing|certificate|cert\\b|integrity|tamper|trusted|apk.?sig)"
    )

internal val SIGNATURE_LITERAL = Regex(
        "(?i)(signature|signing cert|certificate|sha-?256|sha-?1|message ?digest|apk ?sig)"
    )

internal val NEGATIVE_CHECK_NAME = Regex(
        "(?i)(invalid|mismatch|different|modified|tampered|hacked|untrusted|failed|failure|bad|wrong|" +
            "debug|rooted|emulator|frida|xposed|hook)"
    )

internal val NEGATIVE_INSTALLER_NAME = Regex(
        "(?i)(side.?load|not.?from|not.?install|not.?play|non.?play|unknown|untrusted|unofficial|" +
            "third.?party|warn|invalid|block|error|fail|bad)"
    )

internal val JSON_OPT_METHOD = Regex("(?i)^(optBoolean|optInt)$")

internal val CLASS_TOKEN_NAME = Regex("[A-Z]+(?=[A-Z][a-z]|$)|[A-Z]?[a-z]+|[0-9]+")

internal val DEX_NUMBER = Regex("""classes(\d*)\.dex$""")

internal val MANIFEST_PACKAGE = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$")

internal val NON_APP_PACKAGES = listOf(
        "android.", "androidx.", "com.android.", "com.google.", "kotlin.", "kotlinx.",
        "java.", "javax.", "dalvik.", "sun.", "org.json.", "org.apache.", "org.jetbrains.",
        "org.slf4j.", "okhttp3.", "okio.", "retrofit2.", "com.squareup.", "com.facebook.",
        "com.mbridge.", "com.unity3d.", "com.unity.", "com.epicgames.", "com.cocos2dx.",
        "com.libgdx.", "com.badlogic.", "com.applovin.", "com.ironsource.", "com.vungle.",
        "com.chartboost.", "com.inmobi.", "com.tapjoy.", "com.adcolony.", "com.mopub.",
        "com.fyber.", "com.startapp.", "com.smaato.", "com.mintegral.", "com.bytedance.",
        "io.bidmachine.", "com.moloco.", "com.ogury.", "com.teads.",
        "com.pangle.", "com.tencent.", "com.adjust.", "com.appsflyer.", "com.onesignal.",
        "com.amplitude.", "com.mixpanel.", "com.segment.", "com.braze.", "com.clevertap.",
        "com.sentry.", "io.sentry.", "com.bugsnag.", "com.crashlytics.", "com.flurry.",
        "com.huawei.", "com.bumptech.", "com.airbnb.", "com.jakewharton.",
        // Deliberately no "com.github.": countless open-source apps use
        // com.github.<author>.<app> as their own applicationId, so a
        // blanket prefix marks the app's own code as third-party.
        // GitHub-hosted libraries in normal apps are still excluded by
        // app-root matching (isAppOwn), not by this list.
        "com.iab.", "com.bykv.", "com.pgl.", "com.apm.", "org.chromium.",
        "dagger.", "io.reactivex.", "org.reactivestreams.", "org.greenrobot."
    )

internal val TRACKER_PREFIXES = listOf(
        "Lcom/google/firebase/analytics/",
        "Lcom/google/firebase/perf/",
        "Lcom/google/android/gms/ads/",
        "Lcom/google/android/gms/analytics/",
        "Lcom/google/android/gms/measurement/",
        "Lcom/google/android/gms/tagmanager/",
        "Lcom/facebook/ads/",
        "Lcom/applovin/",
        "Lcom/unity3d/ads/",
        "Lcom/unity3d/services/",
        "Lcom/ironsource/",
        "Lcom/adjust/sdk/",
        "Lcom/appsflyer/",
        "Lcom/onesignal/",
        "Lcom/amplitude/",
        "Lcom/mixpanel/",
        "Lcom/segment/",
        "Lcom/mopub/",
        "Lcom/chartboost/",
        "Lcom/vungle/",
        "Lcom/inmobi/",
        "Lcom/startapp/",
        "Lio/bidmachine/",
        "Lcom/moloco/",
        "Lcom/ogury/",
        "Lcom/teads/"
    )

internal val LIFECYCLE_NAMES = setOf(
        "onCreate", "onStart", "onResume", "onPause", "onStop", "onDestroy",
        "onAttach", "onDetach", "onCreateView", "onViewCreated", "onActivityCreated",
        "onClick", "onReceive", "onBind", "onStartCommand", "attachBaseContext",
        "onStartLoading", "onStopLoading"
    )

internal val STRONG_NAMES = listOf(
        "isPremium", "isVip", "isPro", "isSubscribed", "isPurchased", "isPaid",
        "hasSubscription", "hasPremium", "hasPro", "hasUnlocked", "hasEntitlement",
        "checkLicense", "verifyPurchase", "verifyLicense", "checkBilling",
        "getSubscriptionStatus", "isTrialExpired", "isFeatureEnabled",
        "isInTrialPeriod", "isTrialActive", "hasActiveTrial", "isOnTrial",
        "hasPremiumAccess", "canAccessPremium", "isMember", "hasMembership",
        "getEntitlementState", "getSubscriptionState", "getUserTier",
        "getAccountTier", "isPlus", "hasPlus", "isGold", "hasGold",
        "isPremiumUser", "isProUser", "isVipUser", "isPremiumMember", "isProMember",
        "getIsPremium", "getIsPro", "getIsVip", "userIsPremium", "userIsPro",
        "isUnlocked", "isSubscribedUser", "isPaidUser", "isPurchased", "hasPurchased",
        "isEntitled", "isAdFree", "hasNoAds", "getHideAds",
        "isPremiumUnlocked", "isProUnlocked",
        "isSubscriptionActive", "isLicenseValid", "isLicenseVerified", "validateLicense",
        "verifyLicenseKey", "checkLicenseValid", "isTrialActive", "getPremiumStatus",
        "getPurchaseState", "getIsSubscribed", "isUserPremium", "isUserPro", "isUserVip",
        "hasActiveSubscription", "isSubscriber", "isProVersion", "isPremiumVersion",
        "isPremiumActive", "isProActive", "isVipActive", "isFullVersion", "isFullUnlocked",
        "checkEntitlement", "hasFeatureAccess", "canAccessPremium", "isMonetizedUser"
    )

internal val CONTEXT_TOKENS = setOf(
        "premium", "vip", "subscription", "subscriptions", "subscribed", "subscribe", "subs",
        "license", "licence", "licensing", "billing", "purchase", "purchases",
        "purchased", "entitlement", "entitlements", "paywall", "iap", "unlock",
        "unlocked", "pro", "sku", "capability", "capabilities"
    )

internal val UI_CLASS_MARKERS = listOf(
        "Activity", "Fragment", "Service", "Application", "Receiver", "Provider",
        "View", "Adapter", "Dialog", "BottomSheet", "Popup", "Window", "Widget", "Layout"
    )

internal val RISKY_COMPANION_FIELD = Regex(
        "(?i)(expir|valid.?until|valid.?to|end.?date|renew|purchase.?token|token|" +
            "receipt|entitlement.?token|subscri.*(?:date|expir))"
    )

internal val NEWSLETTER_HINT = Regex("(?i)news ?letter")

internal val PROMOTED_GETTER_NAME = Regex("(?i)(promoted|sponsored)")

internal val PREMIUM_ENUM_CONSTANT = Regex(
        "(?i)^(premium|pro|plus|paid|subscribed|gold|vip|full|unlocked|patron|lifetime|ultimate|elite)$"
    )

internal val PREMIUM_ENUM_HINT = Regex(
        "(?i)(premium|plus|paid|subscribed|gold|vip|unlocked|patron|lifetime|ultimate)"
    )

internal val STATE_NAME_HINT = Regex(
        "(?i)(entitle|premium|subscri|plus|tier|plan|access|state|status)"
    )

internal val ENTITLEMENT_CLASS = Regex("(?i)(entitle|premium|subscription|billing)")

internal val NEGATIVE_EXPIRY_NAME = Regex("(?i)(expired|expir)")

internal val LONG_EXPIRY_NAME = Regex("(?i)(expir|valid.?until|valid.?to|end.?date|renewal|subscription.?end)")

internal val DURATION_GETTER_NAME = Regex("(?i)(period|duration|interval|timeout|seconds|millis|left|remaining|ttl)")

internal val PREF_WRAPPER_NAME = Regex("(?i)(load|get|read)[a-z0-9_]*boolean")

internal val CONFIG_GETTER_NAME = Regex("(?i)^(getCheck|getShow|isCheck|getEnable)")

internal val PARAM_CONTEXT_NAME = Regex(
        "(?i)(capab|feature|permission|entitle|privilege|tier|plan|gate|access|role|product|sku|subscription|premium|vip|pro\\b)"
    )

internal val ENTRY_CLASS_MARKERS = listOf(
        "Activity", "Fragment", "Service", "Application", "Receiver", "Provider"
    )

internal val PREMIUM_STRING = Regex(
        "(premium|vip|subscri|licen[cs]|purchase|entitlement|paywall|unlock|in-?app|\\btrial\\b|upgrade|billing|\\bsku\\b|temp_?pro)",
        RegexOption.IGNORE_CASE
    )

internal val LIBRARY_PREFIXES = listOf(
        "Landroid/", "Landroidx/", "Lkotlin/", "Lkotlinx/", "Ljava/", "Ljavax/",
        "Ldalvik/", "Lsun/", "Lorg/json/", "Lorg/apache/", "Lorg/slf4j/",
        "Lorg/jetbrains/", "Lokhttp3/", "Lokio/", "Lretrofit2/",
        "Lcom/google/", "Lcom/squareup/", "Lcom/android/", "Lcom/facebook/",
        "Lcom/mbridge/", "Lcom/unity3d/", "Lcom/unity/", "Lcom/epicgames/",
        "Lcom/cocos2dx/", "Lcom/libgdx/", "Lcom/badlogic/", "Lcom/applovin/",
        "Lcom/ironsource/", "Lcom/vungle/", "Lcom/chartboost/", "Lcom/inmobi/",
        "Lcom/tapjoy/", "Lcom/adcolony/", "Lcom/mopub/", "Lcom/fyber/",
        "Lcom/startapp/", "Lcom/smaato/", "Lcom/mintegral/", "Lcom/bytedance/",
        "Lcom/pangle/", "Lcom/tencent/", "Lcom/adjust/", "Lcom/appsflyer/",
        "Lcom/onesignal/", "Lcom/amplitude/", "Lcom/mixpanel/", "Lcom/segment/",
        "Lcom/braze/", "Lcom/clevertap/", "Lcom/sentry/", "Lio/sentry/",
        "Lcom/bugsnag/", "Lcom/crashlytics/", "Lcom/flurry/", "Lcom/huawei/",
        "Lcom/bumptech/", "Lcom/airbnb/", "Lcom/jakewharton/",
        // Deliberately no "Lcom/github/" (see NON_APP_PACKAGES above).
        "Ldagger/", "Lio/reactivex/", "Lorg/reactivestreams/", "Lorg/greenrobot/",
        // Large ad-mediation / measurement SDKs whose class counts can rival
        // the app's own code (e.g. Lumii ships ~425 com/iab classes vs ~472
        // app classes): never app code, and must not win root detection.
        "Lcom/iab/", "Lcom/bykv/", "Lcom/pgl/", "Lcom/apm/", "Lorg/chromium/",
        "Lio/bidmachine/", "Lcom/moloco/", "Lcom/ogury/", "Lcom/teads/"
    )
