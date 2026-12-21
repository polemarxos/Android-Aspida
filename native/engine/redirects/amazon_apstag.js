// Aspida stand-in for Amazon's ad bids (apstag): no bids.
(function () {
  'use strict';
  var noop = function () { };
  window.apstag = {
    _Q: [], init: noop, setDisplayBids: noop, rpa: noop, upa: noop, dpa: noop,
    fetchBids: function (cfg, cb) { if (typeof cb === 'function') setTimeout(function () { try { cb([]); } catch (e) { } }, 0); },
    targetingKeys: function () { return []; }
  };
})();
