// Aspida stand-in for Fingerprint2: no fingerprint.
(function () {
  'use strict';
  var F = function () { };
  F.get = function (o, cb) { var f = typeof o === 'function' ? o : cb; if (typeof f === 'function') setTimeout(function () { f([], []); }, 1); };
  F.getV18 = F.get;
  F.getPromise = function () { return Promise.resolve([]); };
  F.x64hash128 = function () { return ''; };
  F.prototype.get = function (cb) { if (typeof cb === 'function') setTimeout(function () { cb('', []); }, 1); };
  window.Fingerprint2 = F;
})();
