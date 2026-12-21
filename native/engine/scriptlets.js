(function (calls) {
  'use strict';
  // Aspida page scripts: the common "scriptlets" of AdGuard and uBlock Origin lists, written
  // from their documented behaviour. Each call is [name, arg1, arg2, ...].
  var W = window, D = document;
  var tag = 'aspida' + Math.random().toString(36).slice(2, 8);

  function toRe(s) {
    if (s === undefined || s === null || s === '' || s === '*') return /[\s\S]*/;
    var m = /^\/(.+)\/([dgimsuy]*)$/.exec(s);
    if (m) { try { return new RegExp(m[1], m[2]); } catch (e) { } }
    return new RegExp(String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  }
  // "!text" means: everything that doesn't match.
  function matcher(s) {
    if (s === undefined || s === null || s === '') return function () { return true; };
    var not = false;
    if (s.charAt(0) === '!') { not = true; s = s.slice(1); }
    var re = toRe(s);
    return function (v) { return re.test(String(v)) !== not; };
  }
  function delayMatcher(s) {
    if (s === undefined || s === null || s === '' || s === '*') return function () { return true; };
    var not = false;
    if (s.charAt(0) === '!') { not = true; s = s.slice(1); }
    var n = parseInt(s, 10);
    return function (d) { return (Number(d) === n) !== not; };
  }
  function fnText(f) { try { return typeof f === 'function' ? Function.prototype.toString.call(f) : String(f); } catch (e) { return ''; } }

  var consts = {
    'undefined': undefined, 'false': false, 'true': true, 'null': null, 'yes': true, 'no': false,
    '': '', 'emptyStr': '', 'emptyObj': {}, 'emptyArr': [], 'noopFunc': function () { },
    'trueFunc': function () { return true; }, 'falseFunc': function () { return false; },
    'throwFunc': function () { throw new Error(); }, 'noopPromiseResolve': function () { return Promise.resolve(new Response()); },
    'noopPromiseReject': function () { return Promise.reject(); }, 'noopCallbackFunc': function () { return function () { }; },
    '-1': -1, 'NaN': NaN, 'Infinity': Infinity
  };
  function constValue(v, trusted) {
    if (Object.prototype.hasOwnProperty.call(consts, v)) {
      var c = consts[v];
      if (v === 'emptyObj') return {};
      if (v === 'emptyArr') return [];
      return c;
    }
    if (/^-?\d+(\.\d+)?$/.test(v)) return Number(v);
    if (trusted) { try { return JSON.parse(v); } catch (e) { } }
    if (/^'.*'$/.test(v) || /^".*"$/.test(v)) return v.slice(1, -1);
    return trusted ? v : undefined;
  }

  // Walks "a.b.c"; when a part is missing yet, waits for the page to set it.
  function trap(owner, chain, onFinal) {
    var i = chain.indexOf('.');
    if (i < 0) { onFinal(owner, chain); return; }
    var p = chain.slice(0, i), rest = chain.slice(i + 1);
    var v;
    try { v = owner[p]; } catch (e) { return; }
    if (v !== null && (typeof v === 'object' || typeof v === 'function')) { trap(v, rest, onFinal); return; }
    var cur = v;
    try {
      Object.defineProperty(owner, p, {
        configurable: true, enumerable: true,
        get: function () { return cur; },
        set: function (n) { cur = n; if (n !== null && (typeof n === 'object' || typeof n === 'function')) trap(n, rest, onFinal); }
      });
    } catch (e) { }
  }
  function define(o, p, d) { try { d.configurable = true; Object.defineProperty(o, p, d); } catch (e) { } }

  // Our own errors don't show up as page errors.
  W.addEventListener('error', function (e) { if (e && e.message && String(e.message).indexOf(tag) >= 0) e.preventDefault(); }, true);
  function stop() { throw new ReferenceError(tag); }

  function whenReady(fn) {
    if (D.readyState === 'loading') D.addEventListener('DOMContentLoaded', fn); else fn();
  }
  // Runs fn now and whenever the page changes, for a while (forever with "stay").
  function watch(fn, stay) {
    fn();
    whenReady(fn);
    try {
      var t = null;
      var mo = new MutationObserver(function () { if (!t) t = setTimeout(function () { t = null; fn(); }, 50); });
      mo.observe(D.documentElement, { childList: true, subtree: true, attributes: true });
      if (!stay) setTimeout(function () { mo.disconnect(); }, 15000);
    } catch (e) { }
  }
  // Finds elements, also inside open shadow roots with "a >>> b".
  function query(sel) {
    var parts = String(sel).split('>>>');
    var roots = [D];
    for (var i = 0; i < parts.length; i++) {
      var found = [];
      for (var r = 0; r < roots.length; r++) {
        var list;
        try { list = roots[r].querySelectorAll(parts[i].trim()); } catch (e) { return []; }
        for (var k = 0; k < list.length; k++) found.push(i < parts.length - 1 ? list[k].shadowRoot : list[k]);
      }
      roots = found.filter(Boolean);
    }
    return roots;
  }


  // ---- Advanced hiding (#?#, #$?#): selectors with :has-text(), :contains(), :upward(),
  // :matches-css(), :min-text-length(), :xpath() and :has()/:not() around them.
  var GENERIC_DELAY = 300;
  var PROC = ['has-text', 'contains', '-abp-contains', 'upward', 'matches-css', 'matches-css-before',
    'matches-css-after', 'min-text-length', 'xpath', 'has', '-abp-has', 'not', 'if', 'if-not', 'nth-ancestor', 'matches-attr', 'matches-path', 'matches-media', 'shadow'];
  function textRe(arg) {
    var m = /^\/(.*)\/([a-z]*)$/.exec(arg);
    if (m) { try { return new RegExp(m[1], m[2]); } catch (e) { return null; } }
    arg = arg.replace(/^(["'])(.*)\1$/, '$2');
    return new RegExp(arg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  }
  // Finds the first procedural pseudo-class at the top level of a selector.
  function findProc(sel) {
    var depth = 0, q = '';
    for (var i = 0; i < sel.length; i++) {
      var ch = sel[i];
      if (q) { if (ch === '\\') i++; else if (ch === q) q = ''; continue; }
      if (ch === '"' || ch === "'") { q = ch; continue; }
      if (ch === '\\') { i++; continue; }
      if (ch === '(' || ch === '[') depth++;
      else if (ch === ')' || ch === ']') depth--;
      else if (ch === ':' && depth === 0) {
        var m = /^:([-a-z]+)\(/.exec(sel.slice(i));
        if (m && PROC.indexOf(m[1]) >= 0) {
          var name = m[1], start = i + m[0].length, d = 1, qq = '';
          for (var j = start; j < sel.length; j++) {
            var c = sel[j];
            if (qq) { if (c === '\\') j++; else if (c === qq) qq = ''; continue; }
            if (c === '"' || c === "'") { qq = c; continue; }
            if (c === '\\') { j++; continue; }
            if (c === '(') d++;
            else if (c === ')' && --d === 0) break;
          }
          if (name === 'has' || name === '-abp-has' || name === 'not' || name === 'if' || name === 'if-not') {
            // plain CSS inside: leave it to the browser
            if (findProc(sel.slice(start, j)) < 0 && name !== 'if' && name !== 'if-not') continue;
          }
          return i;
        }
      }
    }
    return -1;
  }
  function cssAll(root, sel) {
    try {
      if (root === D || root.nodeType === 11) return Array.prototype.slice.call(root.querySelectorAll(sel));
      return Array.prototype.slice.call(root.querySelectorAll(/^:scope\b/.test(sel) ? sel : ':scope ' + sel));
    } catch (e) { return null; }
  }
  // select(sel, root): elements matching an advanced selector (root = D or an element).
  function select(sel, root) {
    sel = sel.trim();
    var i = findProc(sel);
    if (i < 0) return cssAll(root, sel) || [];
    var head = sel.slice(0, i).trim(), m = /^:([-a-z]+)\(/.exec(sel.slice(i));
    var name = m[1], start = i + m[0].length, d = 1, j = start, qq = '';
    for (; j < sel.length; j++) {
      var c = sel[j];
      if (qq) { if (c === '\\') j++; else if (c === qq) qq = ''; continue; }
      if (c === '"' || c === "'") { qq = c; continue; }
      if (c === '\\') { j++; continue; }
      if (c === '(') d++; else if (c === ')' && --d === 0) break;
    }
    var arg = sel.slice(start, j), rest = sel.slice(j + 1);
    if (!head || /[>+~\s]$/.test(head)) head += '*';
    var els = cssAll(root, head);
    if (!els) return [];
    var out = [];
    els.forEach(function (el) {
      var r = applyProc(name, arg, el);
      if (r === true) out.push(el); else if (r && r.nodeType === 1) out.push(r);
      else if (Array.isArray(r)) r.forEach(function (x) { out.push(x); });
    });
    if (!rest.trim()) return uniq(out);
    var res = [];
    if (/^\s*[>+~]/.test(rest) || /^\s/.test(rest)) {
      out.forEach(function (el) { chain(el, rest).forEach(function (x) { res.push(x); }); });
    } else {
      // more on the same element: "x:has-text(a):upward(2)", "x:has-text(a).y > z"
      out.forEach(function (el) { chain(el, rest).forEach(function (x) { res.push(x); }); });
    }
    return uniq(res);
  }
  // chain applies what follows an element in a selector: more pseudo-classes, classes, then
  // combinators to go on from there.
  function chain(el, rest) {
    if (!rest.trim()) return [el];
    if (/^\s*[>+~]/.test(rest) || /^\s/.test(rest)) {
      var t = rest.trim();
      if (/^[+~]/.test(t)) {
        var p = el.parentElement; if (!p) return [];
        return select(':scope > :nth-child(' + (Array.prototype.indexOf.call(p.children, el) + 1) + ') ' + t, p);
      }
      return select(t, el);
    }
    var i = findProc(rest);
    if (i !== 0) {
      // plain part first ("." classes, [attrs], :not(...)): check it on this element
      var cut = i < 0 ? rest.search(/[\s>+~]/) : i;
      if (cut < 0) cut = rest.length;
      var plain = rest.slice(0, cut);
      try { if (!el.matches(plain)) return []; } catch (e) { return []; }
      return chain(el, rest.slice(cut));
    }
    var m = /^:([-a-z]+)\(/.exec(rest), d = 1, j = m[0].length, qq = '';
    for (; j < rest.length; j++) {
      var c = rest[j];
      if (qq) { if (c === '\\') j++; else if (c === qq) qq = ''; continue; }
      if (c === '"' || c === "'") { qq = c; continue; }
      if (c === '\\') { j++; continue; }
      if (c === '(') d++; else if (c === ')' && --d === 0) break;
    }
    var r = applyProc(m[1], rest.slice(m[0].length, j), el);
    if (r === true) return chain(el, rest.slice(j + 1));
    if (r && r.nodeType === 1) return chain(r, rest.slice(j + 1));
    if (Array.isArray(r)) {
      var all = [];
      r.forEach(function (x) { chain(x, rest.slice(j + 1)).forEach(function (y) { all.push(y); }); });
      return all;
    }
    return [];
  }
  function uniq(a) { return a.filter(function (x, k) { return x && a.indexOf(x) === k; }); }
  function applyProc(name, arg, el) {
    switch (name) {
      case 'has-text': case 'contains': case '-abp-contains':
        var re = textRe(arg); return !!re && re.test(el.textContent || '');
      case 'min-text-length': return (el.textContent || '').length >= parseInt(arg, 10);
      case 'matches-css': case 'matches-css-before': case 'matches-css-after':
        var k = arg.indexOf(':'); if (k < 0) return false;
        var prop = arg.slice(0, k).trim(), want = arg.slice(k + 1).trim();
        var st = W.getComputedStyle(el, name === 'matches-css' ? null : name === 'matches-css-before' ? '::before' : '::after');
        var v = st ? st.getPropertyValue(prop) : '';
        var r2 = /^\/.*\/[a-z]*$/.test(want) ? textRe(want) : new RegExp('^' + want.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$');
        return !!r2 && r2.test(v);
      case 'upward': case 'nth-ancestor':
        if (/^\d+$/.test(arg.trim())) { var n = parseInt(arg, 10), e = el; while (n-- > 0 && e) e = e.parentElement; return e || false; }
        try { return el.parentElement ? el.parentElement.closest(arg) || false : false; } catch (x) { return false; }
      case 'xpath':
        try { var it = D.evaluate(arg, el, null, 7, null); return it.snapshotLength ? it.snapshotItem(0) : false; } catch (x) { return false; }
      case 'has': case '-abp-has': case 'if':
        var a2 = arg.trim(); return select(/^[>+~]/.test(a2) ? ':scope ' + a2 : a2, el).length > 0;
      case 'not': case 'if-not':
        var a3 = arg.trim();
        if (/^[>+~]/.test(a3)) return select(':scope ' + a3, el).length === 0;
        return select(a3, el.parentElement || D).indexOf(el) < 0;
      case 'matches-attr':
        var parts = arg.split('='), an = textRe(parts[0].replace(/^"|"$/g, '')), av = parts.length > 1 ? textRe(parts.slice(1).join('=').replace(/^"|"$/g, '')) : null;
        for (var q = 0; q < el.attributes.length; q++) { var at = el.attributes[q]; if (an && an.test(at.name) && (!av || av.test(at.value))) return true; }
        return false;
      case 'shadow':
        // Inside the element's own (open) shadow part of the page.
        if (!el.shadowRoot) return false;
        var inner = select(arg, el.shadowRoot);
        return inner.length ? inner : false;
      case 'matches-media':
        try { return W.matchMedia(arg).matches; } catch (x) { return false; }
      case 'matches-path':
        var rp = textRe(arg); return !!rp && rp.test(location.pathname + location.search);
    }
    return false;
  }
  function hideEl(el, action, css) {
    if (action === 'remove') { el.remove(); return; }
    if (action === 'remove-attr' || action === 'remove-class') {
      var re = /^\/.*\/[a-z]*$/.test(css) ? textRe(css) : null, names = css.split(/\s*\|\s*|\s*,\s*/);
      var list = action === 'remove-attr' ? Array.prototype.map.call(el.attributes, function (a) { return a.name; }) : Array.prototype.slice.call(el.classList);
      list.forEach(function (n) {
        if (re ? re.test(n) : names.indexOf(n) >= 0) { if (action === 'remove-attr') el.removeAttribute(n); else el.classList.remove(n); }
      });
      return;
    }
    if (action === 'style') { el.style.cssText += ';' + css; return; }
    el.style.setProperty('display', 'none', 'important');
  }
  function nowValue(v) {
    return String(v).replace('$now$', String(Date.now())).replace('$currentDate$', String(Date()))
      .replace('$currentISODate$', new Date().toISOString());
  }
  function cookieExpires(off) {
    if (!off) return '';
    var s = { '1year': 31536000, '1day': 86400 }[off] || parseInt(off, 10);
    return s ? '; expires=' + new Date(Date.now() + s * 1000).toUTCString() : '';
  }
  function getCookie(name) {
    var all = D.cookie.split(';');
    for (var i = 0; i < all.length; i++) {
      var kv = all[i].trim(), j = kv.indexOf('=');
      if ((j < 0 ? kv : kv.slice(0, j)) === name) return j < 0 ? '' : kv.slice(j + 1);
    }
    return null;
  }
  var safeCookie = /^(true|false|yes|y|no|n|ok|on|off|accept|accepted|notaccepted|reject|rejected|allow|allowed|deny|denied|disallow|enable|enabled|disable|disabled|necessary|required|hide|hidden|essential|nonessential|checked|unchecked|forbidden|forever|-?\d{1,5}|)$/i;
  function setCookie(a, trusted, reload) {
    var name = a[0], value = a[1] === undefined ? '' : a[1];
    if (!name) return;
    if (!trusted && !safeCookie.test(value)) return;
    var path = trusted ? (a[3] || '/') : (a[2] || '/');
    if (path === 'none') path = ''; else path = '; path=' + path;
    var v = trusted ? nowValue(value) : encodeURIComponent(value);
    if (getCookie(name) === v) return;
    var had = getCookie(name) !== null;
    D.cookie = encodeURIComponent(name) + '=' + v + path + (trusted ? cookieExpires(a[2]) : '');
    if (!reload || had || getCookie(name) !== v) return;
    // Reload once, after all page scripts have set their cookies (never in a loop).
    try {
      var key = 'aspida-reload:' + location.pathname;
      if (W.sessionStorage.getItem(key)) return;
      W.sessionStorage.setItem(key, '1');
    } catch (e) { return; }
    if (!W.__aspidaReload) { W.__aspidaReload = true; setTimeout(function () { location.reload(); }, 0); }
  }
  function setStorage(store, a, trusted) {
    var key = a[0], value = a[1];
    if (!key) return;
    try {
      if (value === '$remove$') {
        var re = /^\/.+\/$/.test(key) ? toRe(key) : null;
        if (!re) { store.removeItem(key); return; }
        for (var i = store.length - 1; i >= 0; i--) { var k = store.key(i); if (re.test(k)) store.removeItem(k); }
        return;
      }
      var known = { 'undefined': 'undefined', 'false': 'false', 'true': 'true', 'null': 'null', 'emptyObj': '{}', 'emptyArr': '[]', '': '', 'yes': 'yes', 'no': 'no', 'on': 'on', 'off': 'off', 'accept': 'accept', 'accepted': 'accepted', 'reject': 'reject', 'rejected': 'rejected', 'allowed': 'allowed', 'denied': 'denied' };
      var v;
      if (Object.prototype.hasOwnProperty.call(known, value)) v = known[value];
      else if (/^-?\d{1,5}$/.test(value)) v = value;
      else if (trusted) v = nowValue(value);
      else return;
      store.setItem(key, v);
    } catch (e) { }
  }

  // Strips the given paths from parsed JSON ("a.b", "a.[].b", "a.*.b").
  function prunePaths(obj, paths) {
    var hit = false;
    function walk(o, parts, i) {
      if (o === null || typeof o !== 'object') return;
      var p = parts[i];
      var keys = (p === '[]' || p === '*' || p === '') ? Object.keys(o) : [p];
      for (var k = 0; k < keys.length; k++) {
        if (!(keys[k] in o)) continue;
        if (i === parts.length - 1) { delete o[keys[k]]; hit = true; } else walk(o[keys[k]], parts, i + 1);
      }
    }
    for (var j = 0; j < paths.length; j++) walk(obj, paths[j].replace(/\.\./g, '.*.').split('.'), 0);
    return hit;
  }
  function hasPath(obj, path) {
    var parts = path.split('.');
    var o = obj;
    for (var i = 0; i < parts.length; i++) {
      if (o === null || typeof o !== 'object') return false;
      if (parts[i] === '[]' || parts[i] === '*') return true;
      if (!(parts[i] in o)) return false;
      o = o[parts[i]];
    }
    return true;
  }
  function makePruner(a) {
    var remove = (a[0] || '').split(/ +/).filter(Boolean);
    var need = (a[1] || '').split(/ +/).filter(Boolean);
    return function (obj) {
      if (!remove.length || obj === null || typeof obj !== 'object') return obj;
      for (var i = 0; i < need.length; i++) if (!hasPath(obj, need[i])) return obj;
      prunePaths(obj, remove);
      return obj;
    };
  }
  // "url:/ads/ method:POST" or a plain needle, matched against a request.
  function requestMatcher(s) {
    if (!s || s === '*') return function () { return true; };
    var tests = String(s).split(/\s+/).filter(Boolean).map(function (p) {
      var m = /^(url|method|headers|body|credentials|mode|cache|redirect|referrer|referrerPolicy|integrity|keepalive|signal|priority):(.*)$/.exec(p);
      var key = m ? m[1] : 'url', re = toRe(m ? m[2] : p);
      return function (r) { return re.test(String(r[key] || '')); };
    });
    return function (r) { return tests.every(function (t) { return t(r); }); };
  }
  function fetchInfo(input, init) {
    var url = typeof input === 'string' ? input : (input && input.url) || String(input);
    var method = (init && init.method) || (input && input.method) || 'GET';
    return { url: url, method: method };
  }

  var fetchRules = [], prunedFetch = [];
  var xhrBlock = [], xhrPrune = [];
  function hookFetch() {
    if (W.fetch.__aspida) return;
    var prev = W.fetch;
    var f = function (input, init) {
      var info = fetchInfo(input, init);
      for (var i = 0; i < fetchRules.length; i++) {
        if (fetchRules[i].m(info)) {
          return Promise.resolve(new Response(fetchRules[i].body, { status: 200, statusText: 'OK' }));
        }
      }
      var p = prev.apply(this, arguments);
      var pr = prunedFetch.filter(function (x) { return x.m(info); });
      if (!pr.length) return p;
      return p.then(function (resp) {
        return resp.clone().text().then(function (t) {
          try {
            var o = JSON.parse(t);
            pr.forEach(function (x) { x.prune(o); });
            return new Response(JSON.stringify(o), { status: resp.status, statusText: resp.statusText, headers: resp.headers });
          } catch (e) { return resp; }
        }, function () { return resp; });
      });
    };
    f.__aspida = true;
    W.fetch = f;
  }
  function hookXhr() {
    var P = XMLHttpRequest.prototype;
    if (P.__aspida) return;
    P.__aspida = true;
    var open = P.open, send = P.send;
    P.open = function (method, url) { this.__aspidaReq = { method: method, url: String(url) }; return open.apply(this, arguments); };
    P.send = function () {
      var req = this.__aspidaReq || {}, x = this;
      for (var i = 0; i < xhrBlock.length; i++) {
        if (xhrBlock[i](req)) {
          define(x, 'readyState', { get: function () { return 4; } });
          define(x, 'status', { get: function () { return 200; } });
          define(x, 'statusText', { get: function () { return 'OK'; } });
          define(x, 'responseText', { get: function () { return ''; } });
          define(x, 'response', { get: function () { return x.responseType === 'json' ? {} : ''; } });
          setTimeout(function () {
            ['readystatechange', 'load', 'loadend'].forEach(function (t) { try { x.dispatchEvent(new Event(t)); } catch (e) { } });
          }, 1);
          return;
        }
      }
      var pr = xhrPrune.filter(function (p) { return p.m(req); });
      if (pr.length) {
        var getText = Object.getOwnPropertyDescriptor(P, 'responseText').get;
        var getResp = Object.getOwnPropertyDescriptor(P, 'response').get;
        var cache = null;
        var pruned = function () {
          if (cache !== null) return cache;
          var t = getText.call(x);
          try { var o = JSON.parse(t); pr.forEach(function (p) { p.prune(o); }); cache = JSON.stringify(o); } catch (e) { cache = t; }
          return cache;
        };
        define(x, 'responseText', { get: function () { return x.readyState === 4 ? pruned() : getText.call(x); } });
        define(x, 'response', {
          get: function () {
            if (x.readyState !== 4) return getResp.call(x);
            if (x.responseType === 'json') { try { return JSON.parse(pruned()); } catch (e) { return getResp.call(x); } }
            if (x.responseType === '' || x.responseType === 'text') return pruned();
            return getResp.call(x);
          }
        });
      }
      return send.apply(this, arguments);
    };
  }


  // proxy-apply-config {"skipToString":true}: leave wrapped functions' toString alone (some
  // sites break when it is changed). Read before any script runs.
  var skipToString = false;
  for (var pc = 0; pc < calls.length; pc++) {
    if (calls[pc][0] === 'proxy-apply-config') { try { skipToString = !!JSON.parse(calls[pc][1] || '{}').skipToString; } catch (e) { } }
  }
  // ---- Helpers for the scripts below.
  function resolveChain(chain) {
    var parts = String(chain || '').split('.'), o = W;
    for (var i = 0; i < parts.length - 1; i++) { if (o == null) return null; o = o[parts[i]]; }
    if (o == null) return null;
    return { o: o, p: parts[parts.length - 1] };
  }
  // uBO's "name, value" pairs after the positional arguments ("condition, x", "propsToMatch, y").
  function pairs(list) {
    var o = {};
    for (var i = 0; i + 1 < list.length; i += 2) o[list[i]] = list[i + 1];
    return o;
  }
  function wrapMethod(chain, make) {
    var r = resolveChain(chain);
    if (!r) return;
    var orig = r.o[r.p];
    if (typeof orig !== 'function') return;
    var f = make(orig);
    if (!skipToString) try { f.toString = function () { return orig.toString(); }; } catch (e) { }
    try { r.o[r.p] = f; } catch (e) { define(r.o, r.p, { value: f, writable: true, configurable: true }); }
  }
  function argText(x) { return typeof x === 'string' ? JSON.stringify(x) : String(x); }

  // JSON queries (uBO json-edit): ".a.b", "..key", "[*]", ".*", "[2]", "[?.k==\"v\"]", "[?.k]";
  // then nothing (remove), "=value" or "+={...}" (only trusted rules change values).
  function jsonq(expr) {
    var steps = [], i = 0, s = String(expr || '').trim().replace(/^\$(?=[.\[])/, ''), op = null, val;
    var m = /^(.*?)(\+?=)(.*)$/.exec(s);
    if (m && !/\[\?[^\]]*$/.test(m[1])) { s = m[1]; op = m[2]; try { val = JSON.parse(m[3]); } catch (e) { val = m[3]; } }
    while (i < s.length) {
      var deep = false;
      if (s.startsWith('..', i)) { deep = true; i += 2; } else if (s[i] === '.') i++;
      if (s[i] === '[') {
        var j = s.indexOf(']', i), inner = s.slice(i + 1, j < 0 ? s.length : j);
        i = j < 0 ? s.length : j + 1;
        if (inner === '*') steps.push({ any: true, deep: deep });
        else if (/^-?\d+$/.test(inner)) steps.push({ key: inner, deep: deep });
        else if (inner[0] === '?') {
          var f = /^\?\.?([\w$.-]+)\s*(==|!=|\^=|\$=|\*=)?\s*(.*)$/.exec(inner);
          if (!f) return null;
          var want; try { want = f[3] === '' ? undefined : JSON.parse(f[3]); } catch (e) { want = f[3].replace(/^["']|["']$/g, ''); }
          steps.push({ filter: { path: f[1].split('.'), op: f[2] || '', want: want }, deep: deep });
        } else steps.push({ key: inner.replace(/^["']|["']$/g, ''), deep: deep });
        continue;
      }
      var k = /^[^.[]+/.exec(s.slice(i));
      if (!k) { if (s[i] === '*') { steps.push({ any: true, deep: deep }); i++; continue; } break; }
      steps.push(k[0] === '*' ? { any: true, deep: deep } : { key: k[0], deep: deep });
      i += k[0].length;
    }
    function get(o, path) { for (var q = 0; q < path.length; q++) { if (o == null || typeof o !== 'object') return undefined; o = o[path[q]]; } return o; }
    function pass(f, o) {
      if (o == null || typeof o !== 'object') return false;
      var v = get(o, f.path);
      switch (f.op) {
        case '': return v !== undefined;
        case '==': return v === f.want || String(v) === String(f.want);
        case '!=': return v !== f.want;
        case '^=': return typeof v === 'string' && v.indexOf(f.want) === 0;
        case '$=': return typeof v === 'string' && v.slice(-String(f.want).length) === String(f.want);
        case '*=': return typeof v === 'string' && v.indexOf(f.want) >= 0;
      }
      return false;
    }
    function children(o) { var out = []; if (o && typeof o === 'object') for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) out.push({ p: o, k: k, v: o[k] }); return out; }
    function descendants(o, out) { children(o).forEach(function (c) { out.push(c); descendants(c.v, out); }); return out; }
    return function (root, trusted) {
      if (!steps.length || root == null || typeof root !== 'object') return root;
      var cur = [{ p: null, k: null, v: root }];
      steps.forEach(function (st) {
        var next = [];
        cur.forEach(function (c) {
          var pool = st.deep ? descendants(c.v, []) : children(c.v);
          pool.forEach(function (x) {
            if (st.any) next.push(x);
            else if (st.filter) { if (pass(st.filter, x.v)) next.push(x); }
            else if (String(x.k) === st.key) next.push(x);
          });
        });
        cur = next;
      });
      if (op && !trusted) return root;
      cur.reverse().forEach(function (c) {
        if (!c.p) return;
        if (op === '=') c.p[c.k] = val;
        else if (op === '+=') { if (c.v && typeof c.v === 'object' && val && typeof val === 'object') Object.assign(c.v, val); }
        else if (Array.isArray(c.p)) c.p.splice(Number(c.k), 1);
        else delete c.p[c.k];
      });
      return root;
    };
  }

  // Text of fetch and XMLHttpRequest responses changed on the way in.
  function fetchText(m, fn) {
    var orig = W.fetch;
    var f = function (input, init) {
      var info = fetchInfo(input, init);
      var p = orig.apply(this, arguments);
      if (!m(info)) return p;
      return p.then(function (resp) {
        return resp.clone().text().then(function (t) {
          var out = fn(t);
          if (out === t) return resp;
          return new Response(out, { status: resp.status, statusText: resp.statusText, headers: resp.headers });
        }, function () { return resp; });
      });
    };
    if (!skipToString) try { f.toString = function () { return orig.toString(); }; } catch (e) { }
    W.fetch = f;
  }
  function xhrText(m, fn) {
    var P = XMLHttpRequest.prototype, open = P.open, send = P.send;
    var getText = Object.getOwnPropertyDescriptor(P, 'responseText').get;
    var getResp = Object.getOwnPropertyDescriptor(P, 'response').get;
    P.open = function (method, url) { this.__aspidaTx = { method: method, url: String(url) }; return open.apply(this, arguments); };
    P.send = function () {
      var x = this, req = x.__aspidaTx || {};
      if (m(req)) {
        var cache = null;
        var changed = function () { if (cache === null) { var t = getText.call(x); try { cache = fn(t); } catch (e) { cache = t; } } return cache; };
        define(x, 'responseText', { get: function () { return x.readyState === 4 ? changed() : getText.call(x); } });
        define(x, 'response', {
          get: function () {
            if (x.readyState !== 4) return getResp.call(x);
            if (x.responseType === 'json') { try { return JSON.parse(changed()); } catch (e) { return getResp.call(x); } }
            if (x.responseType === '' || x.responseType === 'text') return changed();
            return getResp.call(x);
          }
        });
      }
      return send.apply(this, arguments);
    };
  }
  function urlMatch(s) { return requestMatcher(s); }
  function replacer(pattern, repl) {
    var re = /^\/.*\/[a-z]*$/.test(pattern) ? (function () { var k = pattern.lastIndexOf('/'); try { return new RegExp(pattern.slice(1, k), pattern.slice(k + 1) || 'g'); } catch (e) { return null; } })() : null;
    return function (t) {
      if (typeof t !== 'string') return t;
      if (re) return t.replace(re, repl);
      return t.split(pattern).join(repl);
    };
  }
  var timers = { setTimeout: [], setInterval: [] };
  function hookTimer(name) {
    var orig = W[name];
    if (orig.__aspida) return;
    var f = function (fn, delay) {
      var s = fnText(fn), list = timers[name];
      for (var i = 0; i < list.length; i++) {
        var r = list[i];
        if (r.m(s) && r.d(delay)) {
          if (r.boost) { delay = delay * r.boost; continue; }
          return orig.call(this, function () { }, delay);
        }
      }
      var args = Array.prototype.slice.call(arguments);
      args[1] = delay;
      return orig.apply(this, args);
    };
    f.__aspida = true;
    if (!skipToString) try { f.toString = function () { return orig.toString(); }; } catch (e) { }
    W[name] = f;
  }

  var listeners = [];
  function hookListeners() {
    var P = EventTarget.prototype;
    if (P.addEventListener.__aspida) return;
    var orig = P.addEventListener;
    var f = function (type, fn) {
      var s = fnText(fn && fn.handleEvent ? fn.handleEvent : fn);
      for (var i = 0; i < listeners.length; i++) {
        if (listeners[i].t(type) && listeners[i].f(s)) return;
      }
      return orig.apply(this, arguments);
    };
    f.__aspida = true;
    P.addEventListener = f;
  }

  function nodeText(a, replace) {
    var name = (a[0] || '').toLowerCase(), cond = toRe(a[1]);
    var pattern = replace ? toRe(a[2]) : null, repl = replace ? (a[3] || '') : '';
    function check(n) {
      if (!n || n.nodeName.toLowerCase() !== name && !(name === '#text' && n.nodeType === 3)) return;
      var t = n.textContent;
      if (!cond.test(t)) return;
      n.textContent = replace ? t.replace(pattern, repl) : '';
    }
    try {
      new MutationObserver(function (ms) {
        ms.forEach(function (m) {
          m.addedNodes.forEach(function (n) {
            check(n);
            if (n.nodeType === 1 && n.nodeName.toLowerCase() !== name) {
              try { n.querySelectorAll(name).forEach(check); } catch (e) { }
            }
            if (n.nodeType === 1 && name !== '#text') {
              for (var c = n.firstChild; c; c = c.nextSibling) if (c.nodeType === 3 && n.nodeName.toLowerCase() === name) check(n);
            }
          });
        });
      }).observe(D.documentElement, { childList: true, subtree: true });
    } catch (e) { }
    whenReady(function () { try { D.querySelectorAll(name).forEach(check); } catch (e) { } });
  }

  var run = {
    'set-constant': function (a, trusted) {
      var v = constValue(a[1], trusted);
      if (v === undefined && a[1] !== 'undefined') return;
      trap(W, a[0], function (o, p) {
        define(o, p, { get: function () { return v; }, set: function () { } });
      });
    },
    'abort-on-property-read': function (a) {
      trap(W, a[0], function (o, p) { define(o, p, { get: stop, set: function () { } }); });
    },
    'abort-on-property-write': function (a) {
      trap(W, a[0], function (o, p) { define(o, p, { get: function () { return undefined; }, set: stop }); });
    },
    'abort-current-inline-script': function (a, trusted, name) {
      var needle = a[1] ? toRe(a[1]) : null, any = name === 'abort-current-script';
      trap(W, a[0], function (o, p) {
        var cur;
        try { cur = o[p]; } catch (e) { }
        function check() {
          var s = D.currentScript;
          if (s && s.nodeName === 'SCRIPT' && (any || !s.src)) {
            var text = s.src ? s.src : s.textContent;
            if (!needle || needle.test(text) || (any && s.textContent && needle.test(s.textContent))) stop();
          }
        }
        define(o, p, { get: function () { check(); return cur; }, set: function (v) { check(); cur = v; } });
      });
    },
    'abort-on-stack-trace': function (a) {
      var needle = toRe(a[1]);
      trap(W, a[0], function (o, p) {
        var cur;
        try { cur = o[p]; } catch (e) { }
        function check() { var st = new Error().stack || ''; if (needle.test(st)) stop(); }
        define(o, p, { get: function () { check(); return cur; }, set: function (v) { check(); cur = v; } });
      });
    },
    'prevent-setTimeout': function (a) { timers.setTimeout.push({ m: matcher(a[0]), d: delayMatcher(a[1]) }); hookTimer('setTimeout'); },
    'prevent-setInterval': function (a) { timers.setInterval.push({ m: matcher(a[0]), d: delayMatcher(a[1]) }); hookTimer('setInterval'); },
    'adjust-setTimeout': function (a) {
      var b = parseFloat(a[2]); if (!(b > 0 && b <= 50)) b = 0.05;
      timers.setTimeout.push({ m: matcher(a[0]), d: delayMatcher(a[1] || '1000'), boost: b }); hookTimer('setTimeout');
    },
    'adjust-setInterval': function (a) {
      var b = parseFloat(a[2]); if (!(b > 0 && b <= 50)) b = 0.05;
      timers.setInterval.push({ m: matcher(a[0]), d: delayMatcher(a[1] || '1000'), boost: b }); hookTimer('setInterval');
    },
    'prevent-addEventListener': function (a) { listeners.push({ t: matcher(a[0]), f: matcher(a[1]) }); hookListeners(); },
    'prevent-window-open': function (a) {
      var arg = a[0];
      var m = (arg === '0' || arg === '1' || !arg) ? function () { return true; } : matcher(arg);
      var orig = W.open;
      W.open = function (url) {
        if (m(url || '')) {
          var fake = { closed: false, close: function () { }, focus: function () { }, blur: function () { }, document: D.implementation.createHTMLDocument(''), location: {} };
          return fake;
        }
        return orig.apply(W, arguments);
      };
    },
    'prevent-fetch': function (a, trusted) {
      var body = a[1] === 'emptyArr' ? '[]' : a[1] === 'emptyStr' ? '' : trusted && a[1] ? a[1] : '{}';
      fetchRules.push({ m: requestMatcher(a[0]), body: body });
      hookFetch();
    },
    'prevent-xhr': function (a) { xhrBlock.push(requestMatcher(a[0])); hookXhr(); },
    'json-prune': function (a) {
      var prune = makePruner(a);
      var parse = JSON.parse;
      JSON.parse = function () { return prune(parse.apply(this, arguments)); };
      try {
        var rj = Response.prototype.json;
        Response.prototype.json = function () { return rj.apply(this, arguments).then(prune); };
      } catch (e) { }
    },
    'json-prune-fetch-response': function (a) { prunedFetch.push({ m: requestMatcher(a[2]), prune: makePruner(a) }); hookFetch(); },
    'json-prune-xhr-response': function (a) { xhrPrune.push({ m: requestMatcher(a[2]), prune: makePruner(a) }); hookXhr(); },

    'replace-argument': function (a, trusted) {
      if (!trusted) return;
      var pos = parseInt(a[1], 10), raw = a[2] || '', ex = pairs(a.slice(3)), cond = ex.condition ? toRe(ex.condition) : null;
      var val, repl = null;
      if (/^json:/.test(raw)) { try { val = JSON.parse(raw.slice(5)); } catch (e) { return; } }
      else if (/^repl:\//.test(raw)) { var parts = raw.slice(6).split('/'); repl = { re: new RegExp(parts[0], parts[2] || ''), to: parts[1] || '' }; }
      else val = constValue(raw, true);
      wrapMethod(a[0], function (orig) {
        return function () {
          var args = Array.prototype.slice.call(arguments), i = pos < 0 ? args.length + pos : pos;
          if (i >= 0 && (!cond || cond.test(String(args[i])))) args[i] = repl ? String(args[i]).replace(repl.re, repl.to) : val;
          return orig.apply(this, args);
        };
      });
    },
    'suppress-native-method': function (a, trusted) {
      if (!trusted) return;
      var sig = (a[1] || '').split('|').map(function (x) { return x === '*' || x === '' ? null : toRe(x); }), how = a[2] || 'abort';
      wrapMethod(a[0], function (orig) {
        return function () {
          for (var i = 0; i < sig.length; i++) {
            if (sig[i] && !sig[i].test(argText(arguments[i]))) return orig.apply(this, arguments);
          }
          if (how === 'abort') throw new ReferenceError('aspida');
          return undefined;
        };
      });
    },
    'prevent-dom-bypass': function (a, trusted) {
      if (!trusted) return;
      var target = a[1];
      wrapMethod(a[0], function (orig) {
        return function () {
          var r = orig.apply(this, arguments);
          Array.prototype.forEach.call(arguments, function (n) {
            if (!n || n.nodeType !== 1) return;
            var frames = n.tagName === 'IFRAME' ? [n] : Array.prototype.slice.call(n.querySelectorAll ? n.querySelectorAll('iframe') : []);
            frames.forEach(function (f) {
              try {
                var cw = f.contentWindow;
                if (!cw) return;
                if (target) { var r2 = resolveChain(target); if (r2) { var rw = target.split('.'), o = cw; for (var i = 0; i < rw.length - 1; i++) o = o[rw[i]]; o[rw[rw.length - 1]] = r2.o[r2.p]; } }
                else define(f, 'contentWindow', { get: function () { return W; } });
              } catch (e) { }
            });
          });
          return r;
        };
      });
    },
    'href-sanitizer': function (a) {
      var sel = a[0], source = a[1] || 'text', steps = a.slice(2);
      function clean(el) {
        var v = null;
        if (source === 'text') v = (el.textContent || '').trim();
        else if (/^\[.+\]$/.test(source)) v = el.getAttribute(source.slice(1, -1));
        else if (source[0] === '?') { try { v = new URL(el.href).searchParams.get(source.slice(1)); } catch (e) { } }
        if (!v) return;
        steps.forEach(function (st) {
          try {
            if (st === 'base64decode' || st === '-base64') v = atob(v);
            else if (st === '-safebase64') v = atob(v.replace(/-/g, '+').replace(/_/g, '/'));
            else if (st === '-uricomponent') v = decodeURIComponent(v);
          } catch (e) { v = null; }
        });
        if (v && /^https?:\/\//.test(v)) el.setAttribute('href', v);
      }
      watch(function () { query(sel).forEach(clean); }, true);
    },
    'create-html': function (a, trusted) {
      if (!trusted || !a[1]) return;
      var done = false, ms = parseInt(a[2], 10);
      watch(function () {
        if (done) return;
        var p = a[0] === 'html' ? D.documentElement : a[0] === 'head' ? D.head : a[0] === 'body' ? D.body : D.querySelector(a[0]);
        if (!p) return;
        done = true;
        var box = D.createElement('template');
        box.innerHTML = a[1];
        var nodes = Array.prototype.slice.call(box.content.childNodes);
        nodes.forEach(function (n) { p.appendChild(n); });
        if (ms > 0) setTimeout(function () { nodes.forEach(function (n) { n.remove(); }); }, ms);
      }, true);
    },
    'override-element-method': function (a, trusted) {
      if (!trusted) return;
      var sel = a[1], how = a[2] || '';
      wrapMethod(a[0], function (orig) {
        return function () {
          var hit = false;
          try { hit = !sel || this.matches && this.matches(sel); } catch (e) { }
          if (!hit) return orig.apply(this, arguments);
          if (how === 'throw') throw new ReferenceError('aspida');
          return undefined;
        };
      });
    },
    'replace-outbound-text': function (a, trusted) {
      if (!trusted) return;
      var rep = replacer(a[1] || '', a[2] || ''), ex = pairs(a.slice(3)), cond = ex.condition ? toRe(ex.condition) : null;
      wrapMethod(a[0], function (orig) {
        return function () {
          var r = orig.apply(this, arguments);
          if (typeof r !== 'string' || cond && !cond.test(r)) return r;
          return rep(r);
        };
      });
    },
    'replace-fetch-response': function (a, trusted) {
      if (!trusted) return;
      fetchText(urlMatch(a[2]), replacer(a[0] || '', a[1] || ''));
    },
    'replace-xhr-response': function (a, trusted) {
      if (!trusted) return;
      xhrText(urlMatch(a[2]), replacer(a[0] || '', a[1] || ''));
    },
    'json-edit': function (a, trusted) {
      var q = jsonq(a[0]);
      if (!q) return;
      var parse = JSON.parse;
      JSON.parse = function () { return q(parse.apply(this, arguments), trusted); };
      try { var rj = Response.prototype.json; Response.prototype.json = function () { return rj.apply(this, arguments).then(function (o) { return q(o, trusted); }); }; } catch (e) { }
    },
    'json-edit-fetch-response': function (a, trusted) {
      var q = jsonq(a[0]), ex = pairs(a.slice(1));
      if (!q) return;
      fetchText(urlMatch(ex.propsToMatch || a[1]), function (t) { try { return JSON.stringify(q(JSON.parse(t), trusted)); } catch (e) { return t; } });
    },
    'json-edit-xhr-response': function (a, trusted) {
      var q = jsonq(a[0]), ex = pairs(a.slice(1));
      if (!q) return;
      xhrText(urlMatch(ex.propsToMatch || a[1]), function (t) { try { return JSON.stringify(q(JSON.parse(t), trusted)); } catch (e) { return t; } });
    },
    'jsonl-edit-xhr-response': function (a, trusted) {
      var q = jsonq(a[0]), ex = pairs(a.slice(1));
      if (!q) return;
      xhrText(urlMatch(ex.propsToMatch || a[1]), function (t) {
        return t.split('\n').map(function (l) { if (!l.trim()) return l; try { return JSON.stringify(q(JSON.parse(l), trusted)); } catch (e) { return l; } }).join('\n');
      });
    },
    'xml-prune': function (a) {
      var sel = a[0], check = a[1], m = urlMatch(a[2]);
      function prune(t) {
        if (typeof t !== 'string' || t.indexOf('<') < 0) return t;
        try {
          var doc = new DOMParser().parseFromString(t, 'text/xml');
          if (doc.querySelector('parsererror')) return t;
          var find = function (s) {
            var x = /^xpath\((.+)\)$/.exec(s);
            if (!x) return Array.prototype.slice.call(doc.querySelectorAll(s));
            var it = doc.evaluate(x[1], doc, null, 7, null), out = [];
            for (var i = 0; i < it.snapshotLength; i++) out.push(it.snapshotItem(i));
            return out;
          };
          if (check && !find(check).length) return t;
          var nodes = find(sel);
          if (!nodes.length) return t;
          nodes.forEach(function (n) { if (n.nodeType === 2) n.ownerElement.removeAttribute(n.nodeName); else if (n.parentNode) n.parentNode.removeChild(n); });
          return new XMLSerializer().serializeToString(doc);
        } catch (e) { return t; }
      }
      fetchText(m, prune); xhrText(m, prune);
    },
    'm3u-prune': function (a) {
      var pat = a[0] || '', m = urlMatch(a[1]);
      var re = /^\/.*\/[a-z]*$/.test(pat) ? (function () { var k = pat.lastIndexOf('/'); try { return new RegExp(pat.slice(1, k), pat.slice(k + 1)); } catch (e) { return null; } })() : null;
      function prune(t) {
        if (typeof t !== 'string' || t.indexOf('#EXTM3U') < 0) return t;
        if (re && /\\n|\[\\s\\S\]/.test(re.source)) return t.replace(new RegExp(re.source, re.flags.indexOf('g') < 0 ? re.flags + 'g' : re.flags), '');
        var lines = t.split('\n'), out = [];
        for (var i = 0; i < lines.length; i++) {
          var l = lines[i];
          if (l && l[0] !== '#' && (re ? re.test(l) : l.indexOf(pat) >= 0)) {
            while (out.length && /^#EXT(INF|-X-(BYTERANGE|DISCONTINUITY|PROGRAM-DATE-TIME|CUE|DATERANGE|KEY|MAP))/.test(out[out.length - 1])) out.pop();
            continue;
          }
          out.push(l);
        }
        return out.join('\n');
      }
      fetchText(m, prune); xhrText(m, prune);
    },
    'refresh-defuser': function (a) {
      var done = false;
      var defuse = function () {
        if (done) return;
        var m = D.querySelector('meta[http-equiv="refresh" i][content]');
        if (!m) return;
        done = true;
        var ms = Math.max(parseFloat(a[0] || m.getAttribute('content')) || 0, 0) * 1000;
        m.remove();
        setTimeout(function () { try { W.stop(); } catch (e) { } }, ms);
      };
      defuse();
      if (D.readyState === 'loading') D.addEventListener('DOMContentLoaded', defuse, { once: true });
    },
    'no-requestAnimationFrame-if': function (a) {
      var m = matcher(a[0] || '');
      wrapMethod('requestAnimationFrame', function (orig) {
        return function (fn) { if (m(fnText(fn))) return 0; return orig.apply(this, arguments); };
      });
    },
    'prevent-innerHTML': function (a) {
      var sel = a[0], m = a[1] ? toRe(a[1]) : null;
      var d = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
      if (!d || !d.set) return;
      Object.defineProperty(Element.prototype, 'innerHTML', {
        configurable: true, enumerable: d.enumerable, get: d.get,
        set: function (v) {
          var hit = (!sel || (function (el) { try { return el.matches(sel); } catch (e) { return false; } })(this)) && (!m || m.test(String(v)));
          if (hit) return;
          return d.set.call(this, v);
        }
      });
    },
    'spoof-css': function (a) {
      var sel = a[0], props = pairs(a.slice(1));
      var gcs = W.getComputedStyle;
      W.getComputedStyle = function (el) {
        var st = gcs.apply(this, arguments), hit = false;
        try { hit = el && el.matches && el.matches(sel); } catch (e) { }
        if (!hit) return st;
        return new Proxy(st, {
          get: function (t, k) {
            var dash = typeof k === 'string' ? k.replace(/[A-Z]/g, function (c) { return '-' + c.toLowerCase(); }) : k;
            if (typeof k === 'string' && (k in props || dash in props)) return props[k in props ? k : dash];
            if (k === 'getPropertyValue') return function (n) { return n in props ? props[n] : t.getPropertyValue(n); };
            var v = t[k];
            return typeof v === 'function' ? v.bind(t) : v;
          }
        });
      };
    },
    'disable-newtab-links': function () {
      D.addEventListener('click', function (e) {
        var t = e.target && e.target.closest ? e.target.closest('a[target="_blank"]') : null;
        if (t && t.href) { e.preventDefault(); location.href = t.href; }
      }, true);
    },
    'alert-buster': function () { W.alert = function () { }; },
    'prevent-dialog': function (a) {
      watch(function () { query(a[0] || 'dialog').forEach(function (d) { try { d.close && d.close(); } catch (e) { } d.remove(); }); }, false);
    },
    'window-close-if': function (a) {
      if (!a[0] || toRe(a[0]).test(location.href)) { try { W.close(); } catch (e) { } }
    },
    'prevent-canvas': function (a) {
      var m = matcher(a[0] || '');
      wrapMethod('HTMLCanvasElement.prototype.getContext', function (orig) {
        return function (type) { if (m(String(type))) return null; return orig.apply(this, arguments); };
      });
    },
    'prevent-navigation': function (a) {
      if (!W.navigation) return;
      var pat = a[0] || '';
      W.navigation.addEventListener('navigate', function (e) {
        var u = e.destination && e.destination.url;
        if (!u || !e.cancelable) return;
        if (pat === 'location.href' ? u === location.href : toRe(pat).test(u)) e.preventDefault();
      });
    },
    'fingerprint2': function () {
      var F = function () { };
      F.get = function (o, cb) { (cb || o)([], []); };
      F.getPromise = function () { return Promise.resolve([]); };
      F.getV18 = F.get;
      F.x64hash128 = function () { return ''; };
      F.prototype.get = function (cb) { setTimeout(function () { cb('', []); }, 1); };
      define(W, 'Fingerprint2', { value: F, writable: true });
    },

    'edit-inbound-object': function (a, trusted) {
      if (!trusted) return;
      var pos = parseInt(a[1], 10), q = jsonq(a[2]);
      if (!q) return;
      wrapMethod(a[0], function (orig) {
        return function () {
          var args = Array.prototype.slice.call(arguments), i = pos < 0 ? args.length + pos : pos;
          if (args[i] && typeof args[i] === 'object') {
            try { args[i] = q(JSON.parse(JSON.stringify(args[i])), true); } catch (e) { }
          }
          return orig.apply(this, args);
        };
      });
    },
    'edit-object-on-setter': function (a, trusted) {
      var q = jsonq(String(a[1] || '').replace(/^v2:/, ''));
      if (!q || !a[0]) return;
      var parts = a[0].split('.'), last = parts.pop(), owner = W;
      var hook = function (o) {
        var cur = o[last];
        define(o, last, {
          enumerable: true,
          get: function () { return cur; },
          set: function (v) { cur = v && typeof v === 'object' ? q(v, trusted) : v; }
        });
        if (cur && typeof cur === 'object') q(cur, trusted);
      };
      if (!parts.length) hook(owner); else trap(owner, parts.join('.') + '.' + last, function (o) { hook(o); });
    },
    'prevent-clipboard-write': function (a) {
      var m = a[0] ? toRe(a[0]) : null;
      try {
        var C = navigator.clipboard && Object.getPrototypeOf(navigator.clipboard);
        if (C && C.writeText) {
          var wt = C.writeText;
          C.writeText = function (t) { if (!m || m.test(String(t))) return Promise.resolve(); return wt.apply(this, arguments); };
        }
      } catch (e) { }
      D.addEventListener('copy', function (e) {
        try { var t = e.clipboardData && e.clipboardData.getData('text/plain'); if (t && m && m.test(t)) e.preventDefault(); } catch (x) { }
      }, true);
      var ec = D.execCommand;
      D.execCommand = function (cmd) {
        if (String(cmd).toLowerCase() === 'copy') {
          var sel = String(W.getSelection ? W.getSelection() : '');
          var ae = D.activeElement, v = ae && 'value' in ae ? String(ae.value) : '';
          if (!m || m.test(sel) || m.test(v)) return false;
        }
        return ec.apply(this, arguments);
      };
    },
    'json-edit-fetch-request': function (a, trusted) {
      var q = jsonq(a[0]), ex = pairs(a.slice(1)), m = urlMatch(ex.propsToMatch || a[1]);
      if (!q) return;
      var orig = W.fetch;
      W.fetch = function (input, init) {
        try {
          if (init && typeof init.body === 'string' && m(fetchInfo(input, init))) {
            var o = JSON.parse(init.body);
            init = Object.assign({}, init, { body: JSON.stringify(q(o, trusted)) });
            return orig.call(this, input, init);
          }
        } catch (e) { }
        return orig.apply(this, arguments);
      };
    },
    'mpegdash-prune': function (a) {
      var sel = a[0], m = urlMatch(a[1]);
      function prune(t) {
        if (typeof t !== 'string' || t.indexOf('<MPD') < 0) return t;
        try {
          var doc = new DOMParser().parseFromString(t, 'text/xml');
          var hit = doc.querySelectorAll(sel);
          if (!hit.length) return t;
          hit.forEach(function (n) { n.remove(); });
          return new XMLSerializer().serializeToString(doc);
        } catch (e) { return t; }
      }
      fetchText(m, prune); xhrText(m, prune);
    },

    'proxy-apply-config': function () { /* read above */ },
    'multiup': function () {
      // Download buttons inside forms that carry the real link: follow the link instead.
      D.addEventListener('click', function (ev) {
        var t = ev.target && ev.target.closest ? ev.target.closest('button[link]') : null;
        if (!t) return;
        var form = t.closest('form');
        if (!form || form !== t.parentElement) return;
        var link = (t.getAttribute('link') || '').trim();
        if (!/^https?:\/\//.test(link)) return;
        ev.preventDefault();
        ev.stopPropagation();
        location.href = link;
      }, true);
    },
    'aspida-popups': function (a) {
      // Pop-up and pop-under ad tabs: never opened (window.open, or a link clicked by a script).
      var res = [];
      for (var i = 0; i < a.length; i++) { try { res.push(new RegExp(a[i], 'i')); } catch (e) { } }
      function isAd(u) {
        try { u = new URL(String(u), location.href); } catch (e) { return false; }
        if (u.origin === location.origin || !/^https?:$/.test(u.protocol)) return false;
        var s = u.href;
        for (var k = 0; k < res.length; k++) if (res[k].test(s)) return true;
        return false;
      }
      var fake = function () {
        return { closed: false, close: function () { this.closed = true; }, focus: function () { }, blur: function () { },
          postMessage: function () { }, document: { write: function () { }, close: function () { } }, location: { href: '', replace: function () { }, assign: function () { } } };
      };
      // Tab-under: the user taps a link, the page opens that link in a new tab and sends this
      // tab to an ad. Then the link opens here instead, and the trip to the ad is cancelled.
      var lastTap = null, pending = null, until = 0;
      ['click', 'touchend', 'mousedown', 'pointerdown'].forEach(function (ev) {
        D.addEventListener(ev, function (e) {
          if (!e.isTrusted) return;
          var a = e.target && e.target.closest ? e.target.closest('a[href]') : null;
          lastTap = a ? { href: a.href, t: Date.now() } : null;
        }, true);
      });
      function go() { if (pending) { var x = pending; pending = null; location.href = x; } }
      function absolute(u) { try { return new URL(String(u), location.href); } catch (e) { return null; } }
      var wo = W.open;
      W.open = function (u, name) {
        if (u && isAd(u)) return fake();
        var x = u && absolute(u);
        if (x && pending && Date.now() < until && name === '_self' && x.origin !== location.origin) { setTimeout(go, 0); return fake(); }
        if (x && lastTap && Date.now() - lastTap.t < 1500 && x.href === lastTap.href && x.origin === location.origin &&
            (!name || name === '_blank')) {
          pending = x.href; until = Date.now() + 4000;
          if (W.navigation) setTimeout(go, 1500);
          else {
            // No way to cancel the page's own trip: go to the link right after it, and again after
            // its 1-second variant (the later one wins).
            var target = x.href, again = function () { pending = null; location.href = target; };
            setTimeout(again, 5); setTimeout(again, 1050);
          }
          return fake();
        }
        return wo.apply(this, arguments);
      };
      if (W.navigation && W.navigation.addEventListener) {
        W.navigation.addEventListener('navigate', function (e) {
          var dest = e.destination && e.destination.url;
          if (!dest || !e.cancelable || e.userInitiated) return;
          var d = absolute(dest);
          if (!d || d.href === pending) return;
          if (isAd(dest) || pending && Date.now() < until && d.origin !== location.origin) {
            e.preventDefault();
            if (pending) setTimeout(go, 0);
          }
        });
      }
      var ac = HTMLAnchorElement.prototype.click;
      HTMLAnchorElement.prototype.click = function () { if (isAd(this.href)) return; return ac.apply(this, arguments); };
      D.addEventListener('click', function (e) {
        var t = e.target && e.target.closest ? e.target.closest('a[href]') : null;
        if (t && (!e.isTrusted || t.target === '_blank') && isAd(t.href)) { e.preventDefault(); e.stopImmediatePropagation(); return; }
        // Tab-under, second kind: a script "Ctrl-clicks" a copy of the tapped link (new tab).
        if (t && !e.isTrusted && (e.ctrlKey || e.metaKey) && lastTap && Date.now() - lastTap.t < 1500 && t.href === lastTap.href) {
          e.preventDefault(); e.stopImmediatePropagation();
          pending = t.href; until = Date.now() + 4000;
          setTimeout(go, 1500);
        }
      }, true);
    },
    'aspida-generic': function () {
      // Switch on the hiding rules for every site once the page has started (as uBlock does),
      // then ask Aspida for the rules of class and id names that appear later (boxes added by
      // scripts). The answer comes from Aspida itself, on the page's own site.
      var asked = Object.create(null), waiting = [], timer = null, frames = [], fnum = 0, frameEls = Object.create(null);
      function noteFrame(el) {
        // Frames: Aspida says which ones it blocks, so they are hidden (as uBlock does)
        // instead of showing an "Unable to connect" box.
        if (el.tagName !== 'IFRAME' && el.tagName !== 'FRAME') return;
        var s = el.src || el.getAttribute('src') || (el.hasAttribute('srcdoc') ? 'srcdoc' : 'about:blank');
        if (s.length > 2000 || el.__aspidaSrc === s) return;
        el.__aspidaSrc = s;
        var n = el.getAttribute('data-aspida-f');
        if (!n) { n = String(++fnum); el.setAttribute('data-aspida-f', n); }
        frameEls[n] = el;
        frames.push(n + ' ' + s);
      }
      function note(el) {
        if (!el || el.nodeType !== 1) return;
        noteFrame(el);
        if (el.id && !asked[el.id]) { asked[el.id] = 1; waiting.push(el.id); }
        var cl = el.classList;
        if (cl) for (var i = 0; i < cl.length; i++) if (!asked[cl[i]]) { asked[cl[i]] = 1; waiting.push(cl[i]); }
      }
      function send() {
        timer = null;
        var st = D.getElementById('aspida-g');
        while (waiting.length) {
          var part = waiting.splice(0, 150).filter(function (w) { return w.length <= 80 && !/\s/.test(w); });
          if (!part.length) continue;
          var l = D.createElement('link');
          l.rel = 'stylesheet';
          if (st && st.nonce) l.nonce = st.nonce;
          l.href = location.origin + '/__aspida-hide__?w=' + encodeURIComponent(part.join(' '));
          (D.head || D.documentElement).appendChild(l);
        }
        while (frames.length) {
          var fl = D.createElement('link');
          fl.rel = 'stylesheet';
          if (st && st.nonce) fl.nonce = st.nonce;
          fl.href = location.origin + '/__aspida-hide__?f=' + encodeURIComponent(frames.splice(0, 10).join('\n'));
          fl.onload = function () {
            // Also hide them directly (the style sheet can't reach inside shadow roots).
            try {
              var rules = this.sheet.cssRules;
              for (var r = 0; r < rules.length; r++) {
                var m = /data-aspida-f="(\d+)"/.exec(rules[r].selectorText || '');
                if (m && frameEls[m[1]]) frameEls[m[1]].style.setProperty('display', 'none', 'important');
              }
            } catch (e) { }
          };
          (D.head || D.documentElement).appendChild(fl);
        }
      }
      function later() { if (!timer && (waiting.length || frames.length)) timer = setTimeout(send, 200); }
      function on() {
        var st = D.getElementById('aspida-g');
        if (st) st.media = 'all';
        if (!/^https?:$/.test(location.protocol)) return;
        var all = D.querySelectorAll('[id],[class],iframe,frame');
        for (var i = 0; i < all.length; i++) note(all[i]);
        later();
        // Frames inside sealed page parts (open shadow roots) aren't seen by the watcher:
        // look for them a few times.
        var shadowScan = function () {
          var walk = function (root) {
            var els = root.querySelectorAll('*');
            for (var k = 0; k < els.length; k++) {
              var sr = els[k].shadowRoot;
              if (sr) { var fr = sr.querySelectorAll('iframe,frame'); for (var q = 0; q < fr.length; q++) noteFrame(fr[q]); walk(sr); }
            }
          };
          try { walk(D); } catch (e) { }
          later();
        };
        [1000, 3000, 6000].forEach(function (ms) { setTimeout(shadowScan, ms); });
        try {
          new MutationObserver(function (ms) {
            for (var i = 0; i < ms.length; i++) {
              var m = ms[i];
              if (m.type === 'attributes') { note(m.target); continue; }
              for (var j = 0; j < m.addedNodes.length; j++) {
                var n = m.addedNodes[j];
                if (n.nodeType !== 1) continue;
                note(n);
                if (n.firstElementChild) { var sub = n.querySelectorAll('[id],[class],iframe,frame'); for (var k = 0; k < sub.length; k++) note(sub[k]); }
              }
            }
            later();
          }).observe(D.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ['id', 'class', 'src'] });
        } catch (e) { }
      }
      if (D.readyState === 'loading') D.addEventListener('DOMContentLoaded', function () { setTimeout(on, GENERIC_DELAY); });
      else setTimeout(on, GENERIC_DELAY);
    },
    'aspida-hide': function (a) {
      var sel = a[0], action = a[1] || 'hide', css = a[2] || '';
      if (action === 'others') {
        // Hide everything but these (and what is around and inside them).
        watch(function () {
          var keep = select(sel, D);
          if (!keep.length) return;
          var mark = new Set();
          keep.forEach(function (el) { for (var e = el; e; e = e.parentElement) mark.add(e); });
          D.querySelectorAll('body *').forEach(function (el) {
            if (mark.has(el) || /^(SCRIPT|STYLE|LINK|META)$/.test(el.tagName)) return;
            for (var k = 0; k < keep.length; k++) if (keep[k].contains(el)) return;
            el.style.setProperty('display', 'none', 'important');
          });
        }, true);
        return;
      }
      var run = function () { select(sel, D).forEach(function (el) { hideEl(el, action, css); }); };
      watch(run, true);
      if (sel.indexOf(':shadow(') >= 0) {
        // Shadow parts change without the page noticing: look again now and then for a minute.
        var n = 0, iv = setInterval(function () { run(); if (++n >= 40) clearInterval(iv); }, 1500);
      }
    },
    'hide-in-shadow-dom': function (a) {
      var sel = a[0]; if (!sel) return;
      function walk(root) {
        var all = root.querySelectorAll('*');
        for (var i = 0; i < all.length; i++) {
          var sr = all[i].shadowRoot;
          if (sr) {
            try { sr.querySelectorAll(sel).forEach(function (el) { el.style.setProperty('display', 'none', 'important'); }); } catch (e) { }
            walk(sr);
          }
        }
      }
      watch(function () { walk(D); }, true);
      setInterval(function () { walk(D); }, 1500);
    },
    'noeval': function () {
      var f = function () { };
      define(W, 'eval', { value: f, writable: true });
    },
    'nowebrtc': function () {
      ['RTCPeerConnection', 'webkitRTCPeerConnection', 'mozRTCPeerConnection'].forEach(function (n) {
        if (!W[n]) return;
        var dummy = function () { this.close = function () { }; this.createDataChannel = function () { return {}; };
          this.createOffer = function () { return Promise.reject(new Error('WebRTC off')); }; this.addEventListener = function () { }; };
        define(W, n, { value: dummy, writable: true });
      });
    },
    'nobab': function () {
      // BlockAdBlock / FuckAdBlock: always report "no ad blocker".
      var Fake = function () { };
      Fake.prototype.onDetected = function () { return this; };
      Fake.prototype.onNotDetected = function (fn) { try { fn(); } catch (e) { } return this; };
      Fake.prototype.on = function (detected, fn) { if (!detected) try { fn(); } catch (e) { } return this; };
      Fake.prototype.check = function () { return false; };
      Fake.prototype.emitEvent = Fake.prototype.clearEvent = Fake.prototype.setOption = function () { return this; };
      ['BlockAdBlock', 'FuckAdBlock', 'SniffAdBlock'].forEach(function (n) { define(W, n, { value: Fake, writable: true }); });
      ['blockAdBlock', 'fuckAdBlock', 'sniffAdBlock'].forEach(function (n) { define(W, n, { value: new Fake(), writable: true }); });
    },
    'popads-dummy': function () {
      define(W, 'PopAds', { value: {}, writable: false });
      define(W, 'popns', { value: {}, writable: false });
    },
    'remove-class': function (a) {
      var classes = (a[0] || '').split('|').filter(Boolean);
      if (!classes.length) return;
      var sel = a[1] || classes.map(function (c) { return '.' + c; }).join(',');
      watch(function () {
        query(sel).forEach(function (el) { classes.forEach(function (c) { el.classList && el.classList.remove(c); }); });
      }, /stay/.test(a[2] || ''));
    },
    'remove-attr': function (a) {
      var attrs = (a[0] || '').split('|').filter(Boolean);
      if (!attrs.length) return;
      var sel = a[1] || attrs.map(function (x) { return '[' + x + ']'; }).join(',');
      watch(function () {
        query(sel).forEach(function (el) { attrs.forEach(function (x) { el.removeAttribute && el.removeAttribute(x); }); });
      }, /stay/.test(a[2] || ''));
    },
    'set-attr': function (a) {
      if (!a[0] || !a[1]) return;
      watch(function () { query(a[0]).forEach(function (el) { el.setAttribute(a[1], a[2] || ''); }); }, false);
    },
    'remove-cookie': function (a) {
      var m = matcher(a[0]);
      function clear() {
        D.cookie.split(';').forEach(function (kv) {
          var name = kv.split('=')[0].trim();
          if (!name || !m(name)) return;
          var parts = location.hostname.split('.');
          for (var i = 0; i < parts.length; i++) {
            var dom = parts.slice(i).join('.');
            D.cookie = name + '=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/; domain=' + dom;
          }
          D.cookie = name + '=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/';
        });
      }
      clear();
      W.addEventListener('beforeunload', clear);
    },
    'set-cookie': function (a, trusted) { setCookie(a, trusted, false); },
    'set-cookie-reload': function (a, trusted) { setCookie(a, trusted, true); },
    'set-local-storage-item': function (a, trusted) { try { setStorage(W.localStorage, a, trusted); } catch (e) { } },
    'set-session-storage-item': function (a, trusted) { try { setStorage(W.sessionStorage, a, trusted); } catch (e) { } },
    'trusted-click-element': function (a) {
      var sels = (a[0] || '').split(/,(?![^[(]*[\])])/).map(function (s) { return s.trim(); }).filter(Boolean);
      if (!sels.length) return;
      var extra = (a[1] || '').split(',').map(function (s) { return s.trim(); }).filter(Boolean);
      for (var i = 0; i < extra.length; i++) {
        var e = extra[i], not = e.charAt(0) === '!';
        if (not) e = e.slice(1);
        var has = true;
        if (/^cookie:/.test(e)) {
          var kv = e.slice(7), j = kv.indexOf('='), name = j < 0 ? kv : kv.slice(0, j);
          var v = getCookie(name);
          has = v !== null && (j < 0 || toRe(kv.slice(j + 1)).test(v));
        } else if (/^localStorage:/.test(e)) {
          try { has = W.localStorage.getItem(e.slice(13)) !== null; } catch (x) { has = false; }
        }
        if (has === not) return;
      }
      var delay = parseInt(a[2], 10) || 0, done = 0, stopAt = Date.now() + 10000, busy = false;
      function next() {
        if (busy || done >= sels.length || Date.now() > stopAt) return;
        var el = query(sels[done])[0];
        if (!el) return;
        busy = true;
        setTimeout(function () {
          try { el.click(); } catch (e) { }
          done++;
          busy = false;
          next();
        }, done === 0 ? delay : 150);
      }
      watch(next, false);
    },
    'remove-node-text': function (a) { nodeText(a, false); },
    'replace-node-text': function (a) { nodeText(a, true); },
    'prevent-eval-if': function (a) {
      var m = matcher(a[0]), orig = W.eval;
      W.eval = function (s) { if (m(s)) return undefined; return orig.call(W, s); };
    },
    'prevent-element-src-loading': function (a) {
      var tagName = (a[0] || '').toLowerCase(), m = toRe(a[1]);
      var ctor = { script: W.HTMLScriptElement, img: W.HTMLImageElement, iframe: W.HTMLIFrameElement, link: W.HTMLLinkElement }[tagName];
      if (!ctor) return;
      var prop = tagName === 'link' ? 'href' : 'src';
      var d = Object.getOwnPropertyDescriptor(ctor.prototype, prop);
      if (!d || !d.set) return;
      define(ctor.prototype, prop, {
        enumerable: true, get: d.get,
        set: function (v) { if (m.test(String(v))) { var el = this; setTimeout(function () { try { el.dispatchEvent(new Event('load')); } catch (e) { } }, 1); return; } d.set.call(this, v); }
      });
      var sa = Element.prototype.setAttribute;
      Element.prototype.setAttribute = function (n, v) {
        if (this instanceof ctor && String(n).toLowerCase() === prop && m.test(String(v))) return;
        return sa.apply(this, arguments);
      };
    }
  };

  for (var i = 0; i < calls.length; i++) {
    var c = calls[i], name = c[0], trusted = false;
    if (/^trusted-/.test(name) && name !== 'trusted-click-element') { trusted = true; name = name.slice(8); }
    var f = run[name];
    if (!f && name === 'abort-current-script') f = run['abort-current-inline-script'];
    if (!f) continue;
    try { f(c.slice(1), trusted, name); } catch (e) { }
  }
})
