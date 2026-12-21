// Aspida stand-in for Google's ad slots (GPT): the page's ad code runs, no ads are shown.
(function () {
  'use strict';
  var W = window, noop = function () { }, slots = [];
  var self = function () { return this; };
  function Slot(path, sizes, id) { this.path = path || ''; this.id = id || ''; }
  ['addService', 'clearCategoryExclusions', 'clearTargeting', 'defineSizeMapping', 'set', 'setCategoryExclusion',
    'setClickUrl', 'setCollapseEmptyDiv', 'setConfig', 'setForceSafeFrame', 'setSafeFrameConfig', 'setTargeting',
    'updateTargetingFromMap'].forEach(function (m) { Slot.prototype[m] = self; });
  Slot.prototype.get = function () { return null; };
  Slot.prototype.getAdUnitPath = function () { return this.path; };
  Slot.prototype.getSlotElementId = function () { return this.id; };
  Slot.prototype.getAttributeKeys = Slot.prototype.getCategoryExclusions = Slot.prototype.getTargeting =
    Slot.prototype.getTargetingKeys = Slot.prototype.getSizes = Slot.prototype.getServices = function () { return []; };
  Slot.prototype.getResponseInformation = function () { return null; };
  Slot.prototype.getHtml = Slot.prototype.getContentUrl = Slot.prototype.getEscapedQemQueryId = function () { return ''; };
  Slot.prototype.getOutOfPage = function () { return false; };
  Slot.prototype.getSlotId = function () {
    var s = this;
    return { getAdUnitPath: function () { return s.path; }, getDomId: function () { return s.id; }, getId: function () { return s.path + '_0'; }, getName: function () { return s.path; } };
  };
  function Service() { }
  ['addEventListener', 'removeEventListener', 'clear', 'clearCategoryExclusions', 'clearTagForChildDirectedTreatment',
    'clearTargeting', 'collapseEmptyDivs', 'disableInitialLoad', 'display', 'enable', 'enableAsyncRendering',
    'enableLazyLoad', 'enableSingleRequest', 'enableSyncRendering', 'enableVideoAds', 'refresh', 'set',
    'setCategoryExclusion', 'setCentering', 'setConfig', 'setCookieOptions', 'setForceSafeFrame', 'setLocation',
    'setPrivacySettings', 'setPublisherProvidedId', 'setRequestNonPersonalizedAds', 'setSafeFrameConfig',
    'setTagForChildDirectedTreatment', 'setTagForUnderAgeOfConsent', 'setTargeting', 'setVideoContent',
    'updateCorrelator', 'setContent', 'setRefreshUnfilledSlots', 'notifyUnfilledSlots', 'setVisibility', 'getName']
    .forEach(function (m) { Service.prototype[m] = self; });
  Service.prototype.get = function () { return null; };
  Service.prototype.getAttributeKeys = Service.prototype.getTargeting = Service.prototype.getTargetingKeys = function () { return []; };
  Service.prototype.getSlots = function () { return slots.slice(); };
  Service.prototype.getSlotIdMap = function () { return {}; };
  Service.prototype.isInitialLoadDisabled = function () { return false; };
  var pubads = new Service(), companion = new Service(), content = new Service();
  var old = W.googletag && Array.isArray(W.googletag.cmd) ? W.googletag.cmd : [];
  var run = function (f) { try { if (typeof f === 'function') f(); } catch (e) { setTimeout(function () { throw e; }); } };
  var tag = {
    apiReady: true, pubadsReady: true,
    cmd: { push: function () { for (var i = 0; i < arguments.length; i++) run(arguments[i]); return 1; } },
    companionAds: function () { return companion; },
    content: function () { return content; },
    defineOutOfPageSlot: function (path, id) { var s = new Slot(path, [], id); slots.push(s); return s; },
    defineSlot: function (path, sizes, id) { var s = new Slot(path, sizes, id); slots.push(s); return s; },
    destroySlots: function () { slots.length = 0; return true; },
    disablePublisherConsole: noop, display: noop, enableServices: noop, openConsole: noop,
    getConfig: function () { return {}; }, setConfig: noop, setAdIframeTitle: noop,
    getVersion: function () { return ''; },
    pubads: function () { return pubads; },
    sizeMapping: function () { var b = { addSize: function () { return b; }, build: function () { return []; } }; return b; },
    secureSignalProviders: { push: noop, clearAllCache: noop },
    enums: { OutOfPageFormat: { BOTTOM_ANCHOR: 3, INTERSTITIAL: 5, LEFT_SIDE_RAIL: 6, REWARDED: 4, RIGHT_SIDE_RAIL: 7, TOP_ANCHOR: 2 }, TrafficSource: { ORGANIC: 0, PURCHASED: 1 } }
  };
  W.googletag = tag;
  old.forEach(run);
})();
