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
    'matches-css-after', 'min-text-length', 'xpath', 'has', '-abp-has', 'not', 'if', 'if-not', 'nth-ancestor', 'matches-attr', 'matches-path'];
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
      if (root === D) return Array.prototype.slice.call(D.querySelectorAll(sel));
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
      case 'matches-path':
        var rp = textRe(arg); return !!rp && rp.test(location.pathname + location.search);
    }
    return false;
  }
  function hideEl(el, action, css) {
    if (action === 'remove') { el.remove(); return; }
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

  var nativeFetch = W.fetch, fetchRules = [], prunedFetch = [];
  var xhrBlock = [], xhrPrune = [];
  function hookFetch() {
    if (W.fetch.__aspida) return;
    var f = function (input, init) {
      var info = fetchInfo(input, init);
      for (var i = 0; i < fetchRules.length; i++) {
        if (fetchRules[i].m(info)) {
          return Promise.resolve(new Response(fetchRules[i].body, { status: 200, statusText: 'OK' }));
        }
      }
      var p = nativeFetch.apply(this, arguments);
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
    try { f.toString = function () { return orig.toString(); }; } catch (e) { }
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
    'prevent-fetch': function (a) {
      var body = a[1] === 'emptyArr' ? '[]' : a[1] === 'emptyStr' ? '' : '{}';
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
      // Switch on the hiding rules for every site once the page has started (as uBlock does).
      function on() { var st = D.getElementById('aspida-g'); if (st) st.media = 'all'; }
      if (D.readyState === 'loading') D.addEventListener('DOMContentLoaded', function () { setTimeout(on, GENERIC_DELAY); });
      else setTimeout(on, GENERIC_DELAY);
    },
    'aspida-hide': function (a) {
      var sel = a[0], action = a[1] || 'hide', css = a[2] || '';
      watch(function () { select(sel, D).forEach(function (el) { hideEl(el, action, css); }); }, true);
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
