// Aspida stand-in for Google's page ads (adsbygoogle): ad boxes are marked done, with no ad.
(function () {
  'use strict';
  var W = window;
  function mark() {
    var list = document.querySelectorAll('ins.adsbygoogle');
    for (var i = 0; i < list.length; i++) {
      if (!list[i].hasAttribute('data-adsbygoogle-status')) list[i].setAttribute('data-adsbygoogle-status', 'done');
      if (!list[i].hasAttribute('data-ad-status')) list[i].setAttribute('data-ad-status', 'unfilled');
    }
  }
  var queued = Array.isArray(W.adsbygoogle) ? W.adsbygoogle.length : 0;
  W.adsbygoogle = { loaded: true, push: function () { mark(); return 0; } };
  if (queued) mark();
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', mark, { once: true });
})();
