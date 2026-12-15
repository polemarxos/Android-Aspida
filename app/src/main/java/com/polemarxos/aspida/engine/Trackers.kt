package com.polemarxos.aspida.engine

/** A tracker library, recognised by the Java package names of its code. */
data class Tracker(val name: String, val kind: Kind, val packages: List<String>) {
    enum class Kind(val label: String) {
        ADS("Advertising"),
        ANALYTICS("Analytics"),
        ATTRIBUTION("Ad attribution"),
        CRASH("Crash reporting"),
        PROFILING("Profiling / marketing"),
        IDENTIFICATION("Identification"),
    }
}

/**
 * Well-known tracker libraries (after the Exodus Privacy list). Matching is by package name of the code
 * inside the app, so a tracker whose code was renamed by an obfuscator is not found.
 */
object Trackers {
    val all: List<Tracker> = listOf(
        // Advertising
        Tracker("Google AdMob", Tracker.Kind.ADS, listOf("com.google.android.gms.ads", "com.google.ads")),
        Tracker("Google Ad Manager / IMA", Tracker.Kind.ADS, listOf("com.google.ads.interactivemedia")),
        Tracker("Facebook Audience Network", Tracker.Kind.ADS, listOf("com.facebook.ads")),
        Tracker("Unity Ads", Tracker.Kind.ADS, listOf("com.unity3d.ads", "com.unity3d.services")),
        Tracker("AppLovin", Tracker.Kind.ADS, listOf("com.applovin")),
        Tracker("ironSource", Tracker.Kind.ADS, listOf("com.ironsource", "com.unity3d.mediation")),
        Tracker("Vungle / Liftoff", Tracker.Kind.ADS, listOf("com.vungle")),
        Tracker("AdColony", Tracker.Kind.ADS, listOf("com.adcolony", "com.jirbo.adcolony")),
        Tracker("Chartboost", Tracker.Kind.ADS, listOf("com.chartboost")),
        Tracker("InMobi", Tracker.Kind.ADS, listOf("com.inmobi")),
        Tracker("Mintegral", Tracker.Kind.ADS, listOf("com.mbridge", "com.mintegral")),
        Tracker("Pangle (TikTok / ByteDance ads)", Tracker.Kind.ADS, listOf("com.bytedance.sdk.openadsdk", "com.bytedance.sdk.component")),
        Tracker("Huawei Ads", Tracker.Kind.ADS, listOf("com.huawei.hms.ads")),
        Tracker("Yandex Ads", Tracker.Kind.ADS, listOf("com.yandex.mobile.ads")),
        Tracker("MoPub", Tracker.Kind.ADS, listOf("com.mopub")),
        Tracker("Start.io", Tracker.Kind.ADS, listOf("com.startapp")),
        Tracker("Tapjoy", Tracker.Kind.ADS, listOf("com.tapjoy")),
        Tracker("Digital Turbine / Fyber", Tracker.Kind.ADS, listOf("com.fyber", "com.digitalturbine")),
        Tracker("Criteo", Tracker.Kind.ADS, listOf("com.criteo")),
        Tracker("Smaato", Tracker.Kind.ADS, listOf("com.smaato")),
        Tracker("Ogury", Tracker.Kind.ADS, listOf("io.presage", "co.ogury")),
        Tracker("Amazon Ads", Tracker.Kind.ADS, listOf("com.amazon.device.ads", "com.amazon.aps")),
        Tracker("HyprMX", Tracker.Kind.ADS, listOf("com.hyprmx")),
        Tracker("Verve / PubNative", Tracker.Kind.ADS, listOf("net.pubnative")),
        Tracker("Xiaomi Ads", Tracker.Kind.ADS, listOf("com.miui.zeus", "com.xiaomi.ad")),
        Tracker("Tencent Ads", Tracker.Kind.ADS, listOf("com.qq.e.ads", "com.qq.e.comm")),
        Tracker("Baidu Ads", Tracker.Kind.ADS, listOf("com.baidu.mobads")),
        // Analytics
        Tracker("Google Firebase Analytics", Tracker.Kind.ANALYTICS, listOf("com.google.firebase.analytics", "com.google.android.gms.measurement")),
        Tracker("Google Analytics", Tracker.Kind.ANALYTICS, listOf("com.google.android.gms.analytics", "com.google.analytics")),
        Tracker("Google Tag Manager", Tracker.Kind.ANALYTICS, listOf("com.google.android.gms.tagmanager", "com.google.tagmanager")),
        Tracker("Facebook Analytics (App Events)", Tracker.Kind.ANALYTICS, listOf("com.facebook.appevents")),
        Tracker("Mixpanel", Tracker.Kind.ANALYTICS, listOf("com.mixpanel")),
        Tracker("Amplitude", Tracker.Kind.ANALYTICS, listOf("com.amplitude")),
        Tracker("Segment", Tracker.Kind.ANALYTICS, listOf("com.segment.analytics")),
        Tracker("Flurry", Tracker.Kind.ANALYTICS, listOf("com.flurry")),
        Tracker("Yandex AppMetrica", Tracker.Kind.ANALYTICS, listOf("com.yandex.metrica", "io.appmetrica")),
        Tracker("Microsoft App Center Analytics", Tracker.Kind.ANALYTICS, listOf("com.microsoft.appcenter.analytics")),
        Tracker("Heap", Tracker.Kind.ANALYTICS, listOf("com.heapanalytics", "io.heap")),
        Tracker("Countly", Tracker.Kind.ANALYTICS, listOf("ly.count.android")),
        Tracker("Matomo", Tracker.Kind.ANALYTICS, listOf("org.matomo", "org.piwik")),
        Tracker("Localytics", Tracker.Kind.ANALYTICS, listOf("com.localytics")),
        Tracker("UXCam", Tracker.Kind.ANALYTICS, listOf("com.uxcam")),
        Tracker("Smartlook", Tracker.Kind.ANALYTICS, listOf("com.smartlook")),
        Tracker("Hotjar / Contentsquare", Tracker.Kind.ANALYTICS, listOf("com.hotjar", "com.contentsquare")),
        Tracker("Umeng", Tracker.Kind.ANALYTICS, listOf("com.umeng")),
        Tracker("Xiaomi Analytics", Tracker.Kind.ANALYTICS, listOf("com.xiaomi.mistatistic", "com.xiaomi.stat", "com.miui.analytics")),
        Tracker("Huawei Analytics", Tracker.Kind.ANALYTICS, listOf("com.huawei.hms.analytics")),
        Tracker("Baidu Mobile Stat", Tracker.Kind.ANALYTICS, listOf("com.baidu.mobstat")),
        Tracker("Tencent MTA / Beacon", Tracker.Kind.ANALYTICS, listOf("com.tencent.stat", "com.tencent.beacon")),
        // Attribution
        Tracker("AppsFlyer", Tracker.Kind.ATTRIBUTION, listOf("com.appsflyer")),
        Tracker("Adjust", Tracker.Kind.ATTRIBUTION, listOf("com.adjust.sdk")),
        Tracker("Branch", Tracker.Kind.ATTRIBUTION, listOf("io.branch")),
        Tracker("Kochava", Tracker.Kind.ATTRIBUTION, listOf("com.kochava")),
        Tracker("Singular", Tracker.Kind.ATTRIBUTION, listOf("com.singular.sdk")),
        Tracker("Tenjin", Tracker.Kind.ATTRIBUTION, listOf("com.tenjin")),
        Tracker("TikTok Business SDK", Tracker.Kind.ATTRIBUTION, listOf("com.tiktok.appevents", "com.tiktok.business")),
        // Crash reporting
        Tracker("Google Firebase Crashlytics", Tracker.Kind.CRASH, listOf("com.google.firebase.crashlytics", "com.crashlytics")),
        Tracker("Sentry", Tracker.Kind.CRASH, listOf("io.sentry")),
        Tracker("Bugsnag", Tracker.Kind.CRASH, listOf("com.bugsnag")),
        Tracker("Instabug", Tracker.Kind.CRASH, listOf("com.instabug")),
        Tracker("Microsoft App Center Crashes", Tracker.Kind.CRASH, listOf("com.microsoft.appcenter.crashes")),
        Tracker("Tencent Bugly", Tracker.Kind.CRASH, listOf("com.tencent.bugly")),
        Tracker("New Relic", Tracker.Kind.CRASH, listOf("com.newrelic")),
        Tracker("Datadog", Tracker.Kind.CRASH, listOf("com.datadog")),
        Tracker("Embrace", Tracker.Kind.CRASH, listOf("io.embrace")),
        Tracker("AppDynamics", Tracker.Kind.CRASH, listOf("com.appdynamics")),
        // Profiling / marketing
        Tracker("Braze", Tracker.Kind.PROFILING, listOf("com.braze", "com.appboy")),
        Tracker("CleverTap", Tracker.Kind.PROFILING, listOf("com.clevertap")),
        Tracker("MoEngage", Tracker.Kind.PROFILING, listOf("com.moengage")),
        Tracker("Airship", Tracker.Kind.PROFILING, listOf("com.urbanairship")),
        Tracker("Leanplum", Tracker.Kind.PROFILING, listOf("com.leanplum")),
        Tracker("OneSignal", Tracker.Kind.PROFILING, listOf("com.onesignal")),
        Tracker("Iterable", Tracker.Kind.PROFILING, listOf("com.iterable")),
        Tracker("Optimizely", Tracker.Kind.PROFILING, listOf("com.optimizely")),
        Tracker("Batch", Tracker.Kind.PROFILING, listOf("com.batch.android")),
        Tracker("Salesforce Marketing Cloud", Tracker.Kind.PROFILING, listOf("com.salesforce.marketingcloud")),
        // Identification / fingerprinting
        Tracker("Facebook Login / Share", Tracker.Kind.IDENTIFICATION, listOf("com.facebook.login", "com.facebook.share")),
        Tracker("FingerprintJS", Tracker.Kind.IDENTIFICATION, listOf("com.fingerprintjs")),
        Tracker("Huq", Tracker.Kind.IDENTIFICATION, listOf("io.huq")),
        Tracker("X-Mode / Outlogic", Tracker.Kind.IDENTIFICATION, listOf("io.mysdk", "com.outlogic")),
        Tracker("Foursquare Pilgrim", Tracker.Kind.IDENTIFICATION, listOf("com.foursquare.pilgrim", "com.foursquare.movement")),
        Tracker("Cuebiq", Tracker.Kind.IDENTIFICATION, listOf("com.cuebiq")),
    )

    /** "com.appsflyer" → the bytes of "Lcom/appsflyer/" (how class names look inside a .dex file). */
    internal val prefixes: List<Pair<ByteArray, Tracker>> = all.flatMap { t ->
        t.packages.map { pkg -> ("L" + pkg.replace('.', '/') + "/").toByteArray(Charsets.US_ASCII) to t }
    }
}
