// Aspida stand-in for Google's video-ad system (IMA SDK). Players load it, ask for ads, get none
// and play the video straight away.
(function () {
  'use strict';
  var W = window;
  if (W.google && W.google.ima && W.google.ima.AdsLoader) return;
  var noop = function () { };

  function Events() { this.ls = {}; }
  Events.prototype.addEventListener = function (types, fn, capture, ctx) {
    var list = Array.isArray(types) ? types : [types];
    for (var i = 0; i < list.length; i++) (this.ls[list[i]] = this.ls[list[i]] || []).push({ fn: fn, ctx: ctx });
  };
  Events.prototype.removeEventListener = function (types, fn) {
    var list = Array.isArray(types) ? types : [types];
    for (var i = 0; i < list.length; i++) {
      var l = this.ls[list[i]];
      if (l) this.ls[list[i]] = l.filter(function (x) { return x.fn !== fn; });
    }
  };
  Events.prototype.fire = function (type, ev) {
    var l = (this.ls[type] || []).slice();
    for (var i = 0; i < l.length; i++) {
      try {
        var f = l[i].fn;
        if (typeof f === 'function') f.call(l[i].ctx || this, ev);
        else if (f && typeof f.handleEvent === 'function') f.handleEvent(ev);
      } catch (e) { setTimeout(function () { throw e; }); }
    }
  };

  var AdEventType = {
    AD_BREAK_FETCH_ERROR: 'adBreakFetchError', AD_BREAK_READY: 'adBreakReady', AD_BUFFERING: 'adBuffering',
    AD_CAN_PLAY: 'adCanPlay', AD_METADATA: 'adMetadata', AD_PROGRESS: 'adProgress', ALL_ADS_COMPLETED: 'allAdsCompleted',
    CLICK: 'click', COMPLETE: 'complete', CONTENT_PAUSE_REQUESTED: 'contentPauseRequested',
    CONTENT_RESUME_REQUESTED: 'contentResumeRequested', DURATION_CHANGE: 'durationChange', FIRST_QUARTILE: 'firstQuartile',
    IMAGE_COLLAPSED: 'imageCollapsed', IMPRESSION: 'impression', INTERACTION: 'interaction', LINEAR_CHANGED: 'linearChanged',
    LOADED: 'loaded', LOG: 'log', MIDPOINT: 'midpoint', PAUSED: 'pause', RESUMED: 'resume',
    SKIPPABLE_STATE_CHANGED: 'skippableStateChanged', SKIPPED: 'skip', STARTED: 'start', THIRD_QUARTILE: 'thirdQuartile',
    USER_CLOSE: 'userClose', VIDEO_CLICKED: 'videoClicked', VIDEO_ICON_CLICKED: 'videoIconClicked',
    VIEWABLE_IMPRESSION: 'viewable_impression', VOLUME_CHANGED: 'volumeChange', VOLUME_MUTED: 'mute'
  };

  function AdEvent(type) { this.type = type; }
  AdEvent.prototype.getAd = function () { return null; };
  AdEvent.prototype.getAdData = function () { return {}; };
  AdEvent.Type = AdEventType;

  function AdError(code, message) { this.code = code || 1009; this.message = message || 'No ads'; }
  AdError.prototype.getErrorCode = function () { return this.code; };
  AdError.prototype.getVastErrorCode = function () { return 303; };
  AdError.prototype.getInnerError = function () { return null; };
  AdError.prototype.getMessage = function () { return this.message; };
  AdError.prototype.getType = function () { return 'adLoadError'; };
  AdError.prototype.toString = function () { return 'AdError ' + this.code + ': ' + this.message; };
  AdError.ErrorCode = {
    ADS_REQUEST_NETWORK_ERROR: 1012, ASSET_FALLBACK_FAILED: 1021, AUTOPLAY_DISALLOWED: 1205,
    FAILED_TO_REQUEST_ADS: 1005, INVALID_ADX_EXTENSION: 1105, INVALID_ARGUMENTS: 1101, UNKNOWN_AD_RESPONSE: 1010,
    UNKNOWN_ERROR: 900, VAST_EMPTY_RESPONSE: 1009, VAST_LOAD_TIMEOUT: 301, VAST_MEDIA_LOAD_TIMEOUT: 402,
    VAST_NO_ADS_AFTER_WRAPPER: 303, VIDEO_PLAY_ERROR: 400
  };
  AdError.Type = { AD_LOAD: 'adLoadError', AD_PLAY: 'adPlayError' };

  function AdErrorEvent(err, ctx) { this.type = 'adError'; this.err = err; this.ctx = ctx; }
  AdErrorEvent.prototype.getError = function () { return this.err; };
  AdErrorEvent.prototype.getUserRequestContext = function () { return this.ctx || {}; };
  AdErrorEvent.Type = { AD_ERROR: 'adError' };

  function AdsManager() { Events.call(this); this.volume = 1; }
  AdsManager.prototype = Object.create(Events.prototype);
  AdsManager.prototype.constructor = AdsManager;
  AdsManager.prototype.start = function () {
    // No ads: hand the video back to the player and say the ads are done.
    var self = this;
    setTimeout(function () {
      self.fire(AdEventType.CONTENT_RESUME_REQUESTED, new AdEvent(AdEventType.CONTENT_RESUME_REQUESTED));
      self.fire(AdEventType.ALL_ADS_COMPLETED, new AdEvent(AdEventType.ALL_ADS_COMPLETED));
    }, 0);
  };
  AdsManager.prototype.getCuePoints = function () { return []; };
  AdsManager.prototype.getRemainingTime = function () { return 0; };
  AdsManager.prototype.getVolume = function () { return this.volume; };
  AdsManager.prototype.setVolume = function (v) { this.volume = v; };
  AdsManager.prototype.getAdSkippableState = function () { return false; };
  AdsManager.prototype.getCurrentAd = function () { return null; };
  AdsManager.prototype.isCustomClickTrackingUsed = function () { return false; };
  AdsManager.prototype.isCustomPlaybackUsed = function () { return false; };
  ['init', 'destroy', 'pause', 'resume', 'resize', 'skip', 'stop', 'collapse', 'expand', 'focus', 'clicked',
    'discardAdBreak', 'requestNextAdBreak', 'updateAdsRenderingSettings', 'configureAdsManager', 'setAutoPlayAdBreaks']
    .forEach(function (m) { AdsManager.prototype[m] = noop; });

  function AdsManagerLoadedEvent(ctx) { this.type = 'adsManagerLoaded'; this.ctx = ctx; }
  AdsManagerLoadedEvent.prototype.getAdsManager = function () { return new AdsManager(); };
  AdsManagerLoadedEvent.prototype.getUserRequestContext = function () { return this.ctx || {}; };
  AdsManagerLoadedEvent.Type = { ADS_MANAGER_LOADED: 'adsManagerLoaded' };

  function ImaSdkSettings() { this.v = { locale: 'en', numRedirects: 4, vpaidMode: 0, autoPlayAdBreaks: true, playerType: '', playerVersion: '', ppid: '', cookies: true }; }
  var S = ImaSdkSettings.prototype;
  S.getCompanionBackfill = function () { return 'always'; };
  S.getDisableCustomPlaybackForIOS10Plus = function () { return false; };
  S.getFeatureFlags = function () { return {}; };
  S.getLocale = function () { return this.v.locale; };
  S.getNumRedirects = function () { return this.v.numRedirects; };
  S.getPlayerType = function () { return this.v.playerType; };
  S.getPlayerVersion = function () { return this.v.playerVersion; };
  S.getPpid = function () { return this.v.ppid; };
  S.getVpaidMode = function () { return this.v.vpaidMode; };
  S.isCookiesEnabled = function () { return this.v.cookies; };
  S.isVpaidAdapter = function () { return false; };
  S.setLocale = function (x) { this.v.locale = x; };
  S.setNumRedirects = function (x) { this.v.numRedirects = x; };
  S.setPlayerType = function (x) { this.v.playerType = x; };
  S.setPlayerVersion = function (x) { this.v.playerVersion = x; };
  S.setPpid = function (x) { this.v.ppid = x; };
  S.setVpaidMode = function (x) { this.v.vpaidMode = x; };
  S.setCookiesEnabled = function (x) { this.v.cookies = !!x; };
  ['setAutoPlayAdBreaks', 'setCompanionBackfill', 'setDisableCustomPlaybackForIOS10Plus', 'setFeatureFlags',
    'setIsVpaidAdapter', 'setSessionId', 'setVpaidAllowed', 'setPageCorrelator', 'setStreamCorrelator']
    .forEach(function (m) { if (!S[m]) S[m] = noop; });
  ImaSdkSettings.CompanionBackfillMode = { ALWAYS: 'always', ON_MASTER_AD: 'on_master_ad' };
  ImaSdkSettings.VpaidMode = { DISABLED: 0, ENABLED: 1, INSECURE: 2 };
  var settings = new ImaSdkSettings();

  function AdsLoader() { Events.call(this); }
  AdsLoader.prototype = Object.create(Events.prototype);
  AdsLoader.prototype.constructor = AdsLoader;
  AdsLoader.prototype.requestAds = function (req, ctx) {
    var self = this;
    setTimeout(function () {
      self.fire('adsManagerLoaded', new AdsManagerLoadedEvent(ctx));
    }, 0);
  };
  AdsLoader.prototype.getSettings = function () { return settings; };
  AdsLoader.prototype.getVersion = function () { return ima.VERSION; };
  ['contentComplete', 'destroy', 'releaseVideoViewForCustomPlayback', 'setVideoViewForCustomPlayback']
    .forEach(function (m) { AdsLoader.prototype[m] = noop; });

  function AdDisplayContainer() { }
  AdDisplayContainer.prototype.initialize = noop;
  AdDisplayContainer.prototype.destroy = noop;

  function AdsRequest() {
    this.adTagUrl = ''; this.adsResponse = null; this.contentDuration = 0; this.contentKeywords = [];
    this.contentTitle = ''; this.forceNonLinearFullSlot = false; this.linearAdSlotWidth = 0; this.linearAdSlotHeight = 0;
    this.nonLinearAdSlotWidth = 0; this.nonLinearAdSlotHeight = 0; this.vastLoadTimeout = 5000;
  }
  ['setAdWillAutoPlay', 'setAdWillPlayMuted', 'setContinuousPlayback', 'setOmidAccessModeRules']
    .forEach(function (m) { AdsRequest.prototype[m] = noop; });

  function AdsRenderingSettings() {
    this.autoAlign = true; this.bitrate = -1; this.enablePreloading = false; this.loadVideoTimeout = 8000;
    this.mimeTypes = null; this.playAdsAfterTime = -1; this.restoreCustomPlaybackStateOnAdBreakComplete = false;
    this.uiElements = null; this.useStyledLinearAds = false; this.useStyledNonLinearAds = false;
  }

  function CompanionAdSelectionSettings() { }
  CompanionAdSelectionSettings.CreativeType = { ALL: 'All', FLASH: 'Flash', IMAGE: 'Image' };
  CompanionAdSelectionSettings.ResourceType = { ALL: 'All', HTML: 'Html', IFRAME: 'IFrame', STATIC: 'Static' };
  CompanionAdSelectionSettings.SizeCriteria = { IGNORE: 'IgnoreSize', SELECT_EXACT_MATCH: 'SelectExactMatch', SELECT_NEAR_MATCH: 'SelectNearMatch' };

  var ima = {
    AdDisplayContainer: AdDisplayContainer, AdError: AdError, AdErrorEvent: AdErrorEvent, AdEvent: AdEvent,
    AdsLoader: AdsLoader, AdsManager: AdsManager, AdsManagerLoadedEvent: AdsManagerLoadedEvent,
    AdsRenderingSettings: AdsRenderingSettings, AdsRequest: AdsRequest,
    CompanionAdSelectionSettings: CompanionAdSelectionSettings, ImaSdkSettings: ImaSdkSettings,
    OmidAccessMode: { DOMAIN: 'domain', FULL: 'full', LIMITED: 'limited' },
    OmidVerificationVendor: { COMSCORE: 7, DOUBLEVERIFY: 3, GOOGLE: 9, INTEGRAL_AD_SCIENCE: 4, MOAT: 2, NIELSEN: 6, OTHER: 1, PIXELATE: 5 },
    UiElements: { AD_ATTRIBUTION: 'adAttribution', COUNTDOWN: 'countdown' },
    ViewMode: { FULLSCREEN: 'fullscreen', NORMAL: 'normal' },
    settings: settings,
    VERSION: '3.700.0'
  };
  W.google = W.google || {};
  W.google.ima = ima;
})();
