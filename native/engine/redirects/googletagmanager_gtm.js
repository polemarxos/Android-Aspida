// Aspida stand-in for Google Tag Manager: tags don't run; pages waiting for it go on.
(function () {
  'use strict';
  var W = window, noop = function () { };
  var call = function (f) { setTimeout(function () { try { f(); } catch (e) { } }, 0); };
  function handle(o) { if (o && typeof o === 'object' && typeof o.eventCallback === 'function') call(o.eventCallback); }
  W.google_tag_manager = W.google_tag_manager || {};
  var dl = W.dataLayer;
  if (Array.isArray(dl)) {
    var push = dl.push;
    dl.push = function () { for (var i = 0; i < arguments.length; i++) handle(arguments[i]); return push.apply(this, arguments); };
    dl.forEach(handle);
    if (dl.hide && typeof dl.hide.end === 'function') { try { dl.hide.end(); } catch (e) { } dl.hide.end = noop; }
  }
})();
