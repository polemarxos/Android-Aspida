// Aspida stand-in for FuckAdBlock / BlockAdBlock: always "no ad blocker".
(function () {
  'use strict';
  var Fake = function () { };
  var later = function (fn) { if (typeof fn === 'function') setTimeout(function () { try { fn(); } catch (e) { } }, 1); };
  Fake.prototype.onDetected = function () { return this; };
  Fake.prototype.onNotDetected = function (fn) { later(fn); return this; };
  Fake.prototype.on = function (detected, fn) { if (!detected) later(fn); return this; };
  Fake.prototype.check = function () { return false; };
  Fake.prototype.emitEvent = Fake.prototype.clearEvent = Fake.prototype.setOption = function () { return this; };
  ['FuckAdBlock', 'BlockAdBlock', 'SniffAdBlock'].forEach(function (n) { window[n] = Fake; });
  ['fuckAdBlock', 'blockAdBlock', 'sniffAdBlock'].forEach(function (n) { window[n] = new Fake(); });
})();
