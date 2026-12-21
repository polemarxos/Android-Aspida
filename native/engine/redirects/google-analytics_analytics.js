// Aspida stand-in for Google Analytics: nothing is sent; pages waiting for it go on.
(function () {
  'use strict';
  var W = window, noop = function () { };
  function Tracker() { }
  Tracker.prototype.get = function () { return undefined; };
  Tracker.prototype.set = noop;
  Tracker.prototype.send = noop;
  var call = function (f) { try { f(); } catch (e) { setTimeout(function () { throw e; }); } };
  var ga = function () {
    var a = arguments, last = a[a.length - 1];
    if (typeof a[0] === 'function') { var f = a[0]; call(function () { f(new Tracker()); }); return; }
    if (last && typeof last === 'object' && typeof last.hitCallback === 'function') call(last.hitCallback);
  };
  ga.create = ga.getByName = function () { return new Tracker(); };
  ga.getAll = function () { return [new Tracker()]; };
  ga.remove = noop;
  ga.loaded = true;
  ga.answer = 42;
  var name = W.GoogleAnalyticsObject || 'ga', queue = W[name] && W[name].q;
  W[name] = ga;
  if (Array.isArray(queue)) queue.forEach(function (args) { ga.apply(null, args); });
  // Old ga.js
  var old = { _getName: noop, _setAccount: noop, _trackEvent: noop, _trackPageview: noop, _setDomainName: noop, _setCustomVar: noop };
  W._gat = { _createTracker: function () { return old; }, _getTracker: function () { return old; }, _getTrackerByName: function () { return old; }, _anonymizeIP: noop };
  W._gaq = { push: function (x) { if (typeof x === 'function') call(x); return 0; } };
  // Pages hidden until Analytics says so ("anti-flicker"): show them.
  var dl = W.dataLayer;
  if (dl && dl.hide && typeof dl.hide.end === 'function') { call(dl.hide.end); dl.hide.end = noop; }
})();
