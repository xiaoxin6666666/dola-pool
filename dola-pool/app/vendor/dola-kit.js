/*!
 * dola-kit  1.0.0   (2026-10-02)
 * ────────────────────────────────────────────────────────────────────────────
 * 给 dola.com 页面用的小插件：**单文件、零依赖、可注入**。只干两件事：
 *   ① 强开时长（例：30 秒）—— 改发出去的提交请求，不碰页面 UI
 *   ② 拿无水印直链 —— 从响应的 video.video_model → video_list[].main_url（base64）解出来
 *
 * 逻辑不是新写的：是从我们自己软件（豆包无限画布）里**已经真机实测过**的那套搬出来的，
 * 只去掉了我们项目特有的全局名与约定，换成一个 DolaKit 命名空间。
 *   实测依据（自家笔记）：
 *     · dola 真实无水印地址 = video.video_model → video_list[].main_url（base64，**另一个 CDN 对象**）
 *       同一部 5 秒片：download_url = 835,802 字节（右下角「Dola AI」）；main_url = 827,805 字节、抽帧干净。
 *       样本：D:\ls2\watermark-compare\{watermarked,unwatermarked}.mp4
 *     · 时长在请求体里可能有多份、还被转义（ability_param 是字符串化 JSON）→ 必须
 *       "JSON 树优先 + 大数字保真校验 + 正则兜底 + 旧秒数文本一起改"。
 *
 * 用法见同目录 README.md。**注入时机：document-start**（页面脚本之前），否则可能错过首个请求。
 * ────────────────────────────────────────────────────────────────────────────
 */
(function (global) {
  'use strict';

  var VERSION = '1.0.0';
  var NS = 'DolaKit';

  // 已经装过 → 只更新配置，不重复挂钩子（重复挂钩子会把请求改两遍、还会互相套娃）
  if (global[NS] && global[NS].__dolaKitInstalled) {
    try { global[NS].setup.apply(null, arguments); } catch (e) { /* 忽略 */ }
    return;
  }

  var config = {
    forceDuration: 0,        // 要强开的秒数（例 30）。0 = 不改请求（默认）
    forceModel: '',          // 要强开的模型键（例 'seedance_v2.5'）。'' = 不改
    injectCameraFixed: true, // 强开且改了模型时，补 "camera_movement":"fixed"（照豆芽助手 Pro 的做法）
    matchUrl: null,          // function(url, body) => bool：这个请求要不要改。默认见 isTarget()
    harvest: true,           // 要不要采集响应里的视频地址（默认开）
    maxResults: 200,         // 最多保留多少条采集结果
    lock: true,              // 把 fetch / XHR 锁住，防页面（埋点库）重新包装顶掉我们
    onResult: null,          // function(item) —— 采到新结果时回调（也可以用 DolaKit.onResult()）
    log: null                // function(...) —— 想接日志就传一个
  };

  var state = {
    version: VERSION,
    installed: false,
    repack: 0,               // 页面尝试重新包装了多少次（锁吞掉的赋值次数）
    hits: { duration: 0, model: 0, text: 0, camera: 0, requests: 0 },
    lastHit: null,           // 最近一次改写的明细
    lastWhy: '',             // 最近一次"没改"的原因（只对真提交留痕，埋点请求不写）
    lastUrl: '',
    count: 0
  };

  var results = [];   // 去重后的结果（新的在前）
  var byKey = {};
  var listeners = [];

  function log() {
    if (typeof config.log !== 'function') return;
    try { config.log.apply(null, arguments); } catch (e) { /* 忽略 */ }
  }

  // ───────────────────────── ② 无水印直链 ─────────────────────────
  // base64 → 文本（地址是 ASCII；顺手容错 url-safe 和缺 padding 两种写法）
  function decodeMainUrl(raw) {
    try {
      var t = String(raw || '').replace(/-/g, '+').replace(/_/g, '/').replace(/\s/g, '');
      var pad = t.length % 4 ? new Array(4 - (t.length % 4) + 1).join('=') : '';
      return global.atob ? global.atob(t + pad) : '';
    } catch (e) { return ''; }
  }

  /**
   * 从 dola 的 video.video_model（JSON 字符串）里取**无水印**直链。
   * video_list[].main_url 是 base64；按 real_bitrate/bitrate 取最高档。
   * 取不到/解不开返回 null（调用方退回带水印的 download_url，绝不静默丢结果）。
   */
  function pickVideoFromModel(model) {
    if (typeof model !== 'string' || model.indexOf('main_url') < 0) return null;
    var parsed = null;
    try { parsed = JSON.parse(model); } catch (e) { return null; }
    var list = parsed && parsed.video_list;
    if (!list || typeof list !== 'object') return null;
    var arr = Object.keys(list).map(function (k) { return list[k]; })
      .filter(function (x) { return x && typeof x.main_url === 'string'; });
    if (!arr.length) return null;
    arr.sort(function (a, b) {
      return (Number(b.real_bitrate) || Number(b.bitrate) || 0) - (Number(a.real_bitrate) || Number(a.bitrate) || 0);
    });
    var top = arr[0];
    var url = decodeMainUrl(top.main_url);
    if (!/^https?:\/\//.test(url)) return null;
    return {
      url: url,
      w: Number(top.vwidth) || 0,
      h: Number(top.vheight) || 0,
      sec: Number(parsed.video_duration) || 0,
      definition: String(top.definition || ''),
      bitrate: Number(top.real_bitrate) || Number(top.bitrate) || 0
    };
  }

  // 稳定的 key：优先用地址里的对象名；取不到就用路径哈希（同址稳定、异址必不同）
  function hashKey(text) {
    var h = 5381;
    for (var i = 0; i < text.length; i += 1) h = ((h * 33) ^ text.charCodeAt(i)) >>> 0;
    return h.toString(36) + '-' + String(text.length);
  }
  function keyOfVideo(node, watermarkedUrl, unwm) {
    var src = String((unwm && unwm.url) || watermarkedUrl || node.vid || node.video_id || '');
    var path = src.split('?')[0].split('#')[0].replace(/\/+$/, '');
    var base = path.slice(path.lastIndexOf('/') + 1).replace(/[^0-9A-Za-z._-]/g, '');
    return base || ('v' + hashKey(path));
  }

  function pushItem(item) {
    if (!item || !item.key) return;
    var existed = byKey[item.key];
    if (existed) {
      // 同一条可能先后被两个响应补全：只补空字段，并保留更新的"消息时间"
      for (var k in item) {
        if (!Object.prototype.hasOwnProperty.call(item, k)) continue;
        if (existed[k] === undefined || existed[k] === '' || existed[k] === null) existed[k] = item[k];
      }
      if (item.msgTime && (!existed.msgTime || item.msgTime > existed.msgTime)) existed.msgTime = item.msgTime;
      return;
    }
    byKey[item.key] = item;
    results.unshift(item);
    while (results.length > config.maxResults) {
      var dropped = results.pop();
      if (dropped) delete byKey[dropped.key];
    }
    state.count = results.length;
    fire(item);
  }

  function fire(item) {
    if (typeof config.onResult === 'function') { try { config.onResult(item); } catch (e) { /* 忽略 */ } }
    for (var i = 0; i < listeners.length; i += 1) { try { listeners[i](item); } catch (e) { /* 忽略 */ } }
  }

  // 递归找 dola 的视频节点（含"消息块塞在字符串里"的两层 JSON）
  function walk(node, depth, ctx) {
    if (!node || depth > 24) return;
    if (typeof node === 'string') {
      // 看着像 JSON 的字符串再解一层（dola 把 messages[N].content 塞成 JSON 文本）
      if (node.length > 16 && node.length <= 300 * 1024 && (node[0] === '{' || node[0] === '[')) {
        try { walk(JSON.parse(node), depth + 1, ctx); } catch (e) { /* 不是 JSON */ }
      }
      return;
    }
    if (Array.isArray(node)) {
      for (var i = 0; i < node.length; i += 1) {
        var el = node[i];
        var next = ctx;
        if (el && typeof el === 'object') {
          var stamp = Number(el.create_time || el.update_time || 0) || 0;
          var ms = stamp > 1e11 ? stamp : stamp * 1000;
          if (ms > 0) next = { msgTime: ms };
        }
        walk(el, depth + 1, next);
      }
      return;
    }
    if (typeof node !== 'object') return;

    var video = node.video;
    if (video && typeof video === 'object' && (video.download_url || video.video_model || video.vid || video.video_id)) {
      var preview = (video.cover && video.cover.image_preview) || {};
      var thumb = (video.cover && video.cover.image_thumb) || {};
      var unwm = pickVideoFromModel(video.video_model);
      var watermarked = typeof video.download_url === 'string' ? video.download_url : '';
      var vid = String(video.vid || video.video_id || '');
      var item = {
        key: keyOfVideo(video, watermarked, unwm),
        kind: 'video',
        site: 'dola',
        url: unwm ? unwm.url : '',                       // 无水印直链（解不出就是空）
        unwatermarked: !!(unwm && unwm.url),
        watermarkedUrl: watermarked,                     // 带水印的那条（兜底用）
        cover: preview.url || thumb.url || '',
        width: (unwm && unwm.w) || preview.width || video.width || 0,
        height: (unwm && unwm.h) || preview.height || video.height || 0,
        duration: (unwm && unwm.sec) || Number(video.duration) || 0,
        definition: (unwm && unwm.definition) || '',
        bitrate: (unwm && unwm.bitrate) || 0,
        vid: vid,
        msgTime: (ctx && ctx.msgTime) || 0,
        at: Date.now()
      };
      if (!item.unwatermarked) log('[dola-kit] 这条视频没解出无水印地址（video_model 缺/坏）→ 只用带水印那条兜底');
      pushItem(item);
    }

    for (var key in node) {
      if (!Object.prototype.hasOwnProperty.call(node, key)) continue;
      // 跳过已经处理过的 video（上面处理了），其余照常递归
      if (key === 'video' && node.video === video) continue;
      walk(node[key], depth + 1, ctx);
    }
  }

  /** 手动喂一段响应（字符串或已解析对象）—— 你的程序要是自己就能抓响应，直接调它 */
  function harvest(data) {
    if (!config.harvest || data === null || data === undefined) return;
    try {
      if (typeof data === 'string') {
        if (data.indexOf('download_url') < 0 && data.indexOf('video_model') < 0 && data.indexOf('main_url') < 0) return;
        walk(JSON.parse(data), 0, null);
      } else {
        walk(data, 0, null);
      }
    } catch (e) { /* 吃异常：绝不让插件把页面弄坏 */ }
  }

  // ───────────────────────── ① 强开时长 / 模型 ─────────────────────────
  // duration 的正则**兜底**：键可能带反斜杠（ability_param 是字符串化 JSON），值一定是数字
  var durationRe = /(\\*)("duration")(\\*)\s*:\s*(\d+)/g;

  // 递归对象树改 key=duration（number / 数字字符串）；值是字符串且含 duration 的再解一层
  function rewriteDurationJson(node, want, seen, olds) {
    if (!node || typeof node !== 'object' || seen.has(node)) return 0;
    seen.add(node);
    var hits = 0;
    for (var key in node) {
      if (!Object.prototype.hasOwnProperty.call(node, key)) continue;
      var val = node[key];
      if (key === 'duration') {
        if (typeof val === 'number') {
          if (val !== want) { if (olds) olds.push(val); node[key] = want; hits += 1; }
        } else if (typeof val === 'string' && /^[0-9]{1,3}$/.test(val)) {
          if (parseInt(val, 10) !== want) { if (olds) olds.push(parseInt(val, 10)); node[key] = String(want); hits += 1; }
        }
      } else if (val && typeof val === 'object') {
        hits += rewriteDurationJson(val, want, seen, olds);
      } else if (typeof val === 'string' && val.length < 200000 && val.indexOf('duration') >= 0) {
        try {
          var inner = JSON.parse(val);
          var n = rewriteDurationJson(inner, want, seen, olds);
          if (n > 0) { node[key] = JSON.stringify(inner); hits += n; }
        } catch (e) { /* 不是 JSON：交给正则兜底 */ }
      }
    }
    return hits;
  }

  // 把请求体里所有字符串中的「旧秒数 + 秒/s」统一改成新值（只动"数字在旧值表里"的）
  function replaceOldDurationTexts(node, want, olds, seen) {
    if (!node || typeof node !== 'object' || seen.has(node)) return 0;
    seen.add(node);
    var hits = 0;
    var TAB = String.fromCharCode(9);
    for (var key in node) {
      if (!Object.prototype.hasOwnProperty.call(node, key)) continue;
      var val = node[key];
      if (typeof val === 'string') {
        if (val.length < 4000 && olds.length) {
          var out = '';
          var i = 0;
          var changed = 0;
          while (i < val.length) {
            var ch = val[i];
            if (ch >= '0' && ch <= '9') {
              var j = i;
              while (j < val.length && val[j] >= '0' && val[j] <= '9') j += 1;
              var numStr = val.slice(i, j);
              var k = j;
              while (k < val.length && (val[k] === ' ' || val[k] === TAB)) k += 1;
              var unit = val[k];
              var sameWant = parseInt(numStr, 10) === want;
              if (numStr.length <= 2 && !sameWant && (unit === '秒' || unit === 's' || unit === 'S')
                && olds.indexOf(parseInt(numStr, 10)) >= 0) {
                out += String(want) + val.slice(j, k) + unit;
                i = k + 1;
                changed += 1;
                continue;
              }
              out += numStr;
              i = j;
              continue;
            }
            out += ch;
            i += 1;
          }
          if (changed) { node[key] = out; hits += changed; }
        }
      } else if (val && typeof val === 'object') {
        hits += replaceOldDurationTexts(val, want, olds, seen);
      }
    }
    return hits;
  }

  function forceDurationIn(bodyStr, want) {
    if (!want || typeof bodyStr !== 'string' || bodyStr.indexOf('ability_param') < 0) {
      return { text: bodyStr, hit: 0, escaped: 0, via: '', jsonHit: 0, oldTextHit: 0 };
    }
    var out = bodyStr;
    var jsonHit = 0;
    var oldTextHit = 0;
    try {
      var root = JSON.parse(bodyStr);
      var olds = [];
      var hits = rewriteDurationJson(root, want, new Set(), olds);
      if (hits > 0) {
        oldTextHit = replaceOldDurationTexts(root, want, olds, new Set());
        var next = JSON.stringify(root);
        // 大数字保真：16 位以上连续数字（雪花 id）前后必须一致，否则丢弃 JSON 结果走正则
        var bigBefore = (bodyStr.match(/[0-9]{16,}/g) || []).join('|');
        var bigAfter = (next.match(/[0-9]{16,}/g) || []).join('|');
        if (bigBefore === bigAfter) { out = next; jsonHit = hits; } else { oldTextHit = 0; }
      }
    } catch (e) { /* 不是合法 JSON：走正则 */ }
    var hit = jsonHit;
    var escaped = 0;
    out = out.replace(durationRe, function (all, left, name, right, digits) {
      if (parseInt(digits, 10) === want) return all;
      hit += 1;
      if (left && left.length) escaped += 1;
      return left + name + right + ':' + want;
    });
    return { text: out, hit: hit, escaped: escaped, via: jsonHit ? (hit > jsonHit ? 'json+re' : 'json') : (hit ? 're' : ''), jsonHit: jsonHit, oldTextHit: oldTextHit };
  }

  // 提示词尾部「，10s」→「，30s」（请求里就这一处跟时长有关的文本）
  function forceDurationTextIn(bodyStr, want) {
    var marker = '"text":"';
    var out = '';
    var i = 0;
    var hit = 0;
    for (;;) {
      var at = bodyStr.indexOf(marker, i);
      if (at < 0) { out += bodyStr.slice(i); break; }
      var start = at + marker.length;
      var e = start;
      while (e < bodyStr.length) {
        var ch = bodyStr[e];
        if (ch === String.fromCharCode(92)) { e += 2; continue; }
        if (ch === '"') break;
        e += 1;
      }
      var value = bodyStr.slice(start, e);
      var fixed = value;
      var unit = value.slice(-1);
      if (unit === 's' || unit === '秒') {
        var d = value.length - 1 - unit.length;
        var digitsEnd = d;
        while (d >= 0 && value[d] >= '0' && value[d] <= '9') d -= 1;
        var digits = value.slice(d + 1, digitsEnd + 1);
        var sep = d >= 0 ? value[d] : '';
        if (digits && (sep === '，' || sep === ',')) { fixed = value.slice(0, d + 1) + want + unit; hit += 1; }
      }
      out += bodyStr.slice(i, start) + fixed;
      i = e;
    }
    return { text: out, hit: hit };
  }

  // 改模型：键名只匹配到 "model（真实请求里形态是 \"model\":\"xxx\"，用 '"model":"' 一处都匹配不到）
  function forceModelIn(bodyStr, want) {
    if (!want || typeof bodyStr !== 'string' || bodyStr.indexOf('ability_param') < 0) return { text: bodyStr, hit: 0 };
    var BS = String.fromCharCode(92);
    var TAB = String.fromCharCode(9);
    var junk = function (ch) { return ch === BS || ch === TAB || ch === ' '; };
    var sep = '"model';
    var parts = bodyStr.split(sep);
    if (parts.length < 2) return { text: bodyStr, hit: 0 };
    var hit = 0;
    for (var i = 1; i < parts.length; i += 1) {
      var p = parts[i];
      var j = 0;
      if (junk(p[j])) j += 1;
      if (p[j] !== '"') continue;
      j += 1;
      while (j < p.length && junk(p[j])) j += 1;
      if (p[j] !== ':') continue;
      j += 1;
      while (j < p.length && junk(p[j])) j += 1;
      if (p[j] === BS) j += 1;
      if (p[j] !== '"') continue;
      var start = j + 1;
      var e = start;
      while (e < p.length && p[e] !== '"' && p[e] !== BS) e += 1;
      parts[i] = p.slice(0, start) + want + p.slice(e);
      hit += 1;
    }
    return { text: parts.join(sep), hit: hit };
  }

  // 强开 30 秒时补 "camera_movement":"fixed"（豆芽助手 Pro 在真浏览器里发的包里就有这个字段）
  function forceCameraFixedIn(bodyStr, enable) {
    if (!enable || typeof bodyStr !== 'string' || bodyStr.indexOf('ability_param') < 0) return { text: bodyStr, hit: 0 };
    try {
      var root = JSON.parse(bodyStr);
      var ca = root && root.chat_ability;
      if (!ca || typeof ca.ability_param !== 'string') return { text: bodyStr, hit: 0 };
      if (ca.ability_param.indexOf('camera_movement') >= 0) return { text: bodyStr, hit: 0 };
      var inner = JSON.parse(ca.ability_param);
      if (!inner || typeof inner !== 'object') return { text: bodyStr, hit: 0 };
      inner.camera_movement = 'fixed';
      ca.ability_param = JSON.stringify(inner);
      var next = JSON.stringify(root);
      var bigBefore = (bodyStr.match(/[0-9]{16,}/g) || []).join('|');
      var bigAfter = (next.match(/[0-9]{16,}/g) || []).join('|');
      if (bigBefore !== bigAfter) return { text: bodyStr, hit: 0 };
      return { text: next, hit: 1 };
    } catch (e) { return { text: bodyStr, hit: 0 }; }
  }

  // 默认目标判据：URL 是完成接口 **或** 请求体带 chat_ability/ability_param
  //   （dola 的提交接口不叫 /chat/completion，是 www.dola.com/im/… → 只按 URL 认会一处都改不到）
  function isTarget(url, body) {
    if (typeof config.matchUrl === 'function') {
      try { return !!config.matchUrl(url, body); } catch (e) { return false; }
    }
    if (String(url || '').indexOf('/chat/completion') >= 0) return true;
    return /chat_ability|ability_param/.test(String(body || ''));
  }

  function applyForcePatches(rawBody) {
    var want = config.forceDuration ? Math.min(600, Math.max(1, Math.round(config.forceDuration))) : 0;
    var model = String(config.forceModel || '');
    var modelDone = forceModelIn(rawBody, model);
    var durDone = want ? forceDurationIn(modelDone.text, want) : { text: modelDone.text, hit: 0, escaped: 0, via: '', oldTextHit: 0 };
    var textDone = want ? forceDurationTextIn(durDone.text, want) : { text: durDone.text, hit: 0 };
    var camDone = (model && config.injectCameraFixed) ? forceCameraFixedIn(textDone.text, true) : { text: textDone.text, hit: 0 };
    var total = modelDone.hit + durDone.hit + textDone.hit + camDone.hit;
    state.hits.requests += 1;
    state.hits.model += modelDone.hit;
    state.hits.duration += durDone.hit;
    state.hits.text += textDone.hit;
    state.hits.camera += camDone.hit;
    state.lastHit = {
      at: Date.now(),
      want: want,
      modelWant: model,
      modelHit: modelDone.hit,
      durationHit: durDone.hit,
      durationEscaped: durDone.escaped,
      via: durDone.via,
      oldTextHit: durDone.oldTextHit || 0,
      textHit: textDone.hit,
      cameraHit: camDone.hit,
      total: total
    };
    return { text: camDone.text, hit: total, info: state.lastHit };
  }

  function maybePatch(url, body) {
    if (!config.forceDuration && !config.forceModel) return body;
    if (typeof body !== 'string' || !body) return body;
    var isSubmitLike = body.indexOf('ability_param') >= 0;   // 只对"像提交"的请求留痕，免得被埋点请求刷掉
    if (!isTarget(url, body)) {
      if (isSubmitLike) state.lastWhy = '请求体像提交，但 matchUrl 判为"不改"：' + String(url).slice(0, 120);
      return body;
    }
    try {
      var done = applyForcePatches(body);
      state.lastUrl = String(url || '').slice(0, 200);
      if (done.hit) state.lastWhy = '';
      else state.lastWhy = '命中了目标请求，但请求体里没有可改的 duration / model（没带 ability_param？）：' + String(url).slice(0, 120);
      return done.hit ? done.text : body;
    } catch (e) {
      state.lastWhy = String((e && e.message) || e);
      return body;
    }
  }

  // ───────────────────────── 挂钩子 ─────────────────────────
  var installed = false;
  var hooks = {};

  function install() {
    if (installed) return true;
    var originalParse = global.JSON.parse.bind(global.JSON);
    var originalFetch = global.fetch && global.fetch.bind(global);
    var xhrProto = global.XMLHttpRequest && global.XMLHttpRequest.prototype;
    var originalOpen = xhrProto && xhrProto.open;
    var originalSend = xhrProto && xhrProto.send;

    // ① JSON.parse：页面每解析一个响应都会走它（最省事、覆盖最广的一条）
    var patchedParse = function () {
      var value = originalParse.apply(null, arguments);
      try { harvest(value); } catch (e) { /* 忽略 */ }
      return value;
    };

    // ② fetch
    var patchedFetch = function () {
      var args = Array.prototype.slice.call(arguments);
      try {
        if (args.length > 1 && args[1] && args[1].body && String(args[0] || '').length) {
          var raw = typeof args[1].body === 'string' ? args[1].body : null;
          if (raw) {
            var after = maybePatch(String(args[0] || ''), raw);
            if (after !== raw) args[1].body = after;
          }
        }
      } catch (e) { /* 忽略 */ }
      var p = originalFetch.apply(null, args);
      try {
        if (p && typeof p.then === 'function') {
          p.then(function (response) {
            try {
              var type = String((response && response.headers && response.headers.get && response.headers.get('content-type')) || '');
              if (!type || /json|text|event-stream/i.test(type)) {
                response.clone().text().then(harvest).catch(function () {});
              }
            } catch (e) { /* 忽略 */ }
          }).catch(function () {});
        }
      } catch (e) { /* 忽略 */ }
      return p;
    };

    // ③ XHR（dola 有一部分请求走它）
    var patchedOpen = function (method, url) {
      try { this.__dolaKitUrl = String(url || ''); } catch (e) { /* 忽略 */ }
      try { this.addEventListener('load', function () { try { harvest(this.responseText); } catch (e) { /* 忽略 */ } }); } catch (e) { /* 忽略 */ }
      return originalOpen.apply(this, arguments);
    };
    var patchedSend = function (body) {
      var send = body;
      try {
        if (typeof body === 'string') {
          var url = String(this.__dolaKitUrl || '');
          send = maybePatch(url, body);
        }
      } catch (e) { /* 忽略 */ }
      return originalSend.call(this, send);
    };

    try { global.JSON.parse = patchedParse; } catch (e) { return false; }
    if (originalFetch) { try { global.fetch = patchedFetch; } catch (e) { /* 忽略 */ } }
    if (originalOpen) { try { xhrProto.open = patchedOpen; } catch (e) { /* 忽略 */ } }
    if (originalSend) { try { xhrProto.send = patchedSend; } catch (e) { /* 忽略 */ } }

    hooks = { patchedParse: patchedParse, patchedFetch: patchedFetch, patchedOpen: patchedOpen, patchedSend: patchedSend, xhrProto: xhrProto };

    // 锁存：页面（埋点库）会不定期重新包装 fetch / XHR —— 被盖掉的那一刻发出去的请求就绕过插件了。
    // 做法：把它变成"只读"：页面赋值被吞掉（不抛错、页面无感），读出来永远是我们。
    //   · 页面「包装我们」：它读到的就是我们的，调用链里依然是我们 ✓
    //   · 页面「换成自己的」：那个实现没被装上 ✓
    // 想统计被吞掉多少次：DolaKit.state().repack
    var lockEntry = function (obj, prop, getter) {
      try {
        Object.defineProperty(obj, prop, { configurable: true, get: getter, set: function () { state.repack += 1; } });
        return true;
      } catch (e) { return false; }
    };
    if (config.lock) {
      lockEntry(global, 'fetch', function () { return patchedFetch; });
      if (xhrProto) {
        lockEntry(xhrProto, 'open', function () { return patchedOpen; });
        lockEntry(xhrProto, 'send', function () { return patchedSend; });
      }
    }

    installed = true;
    state.installed = true;
    log('[dola-kit] 已装上 v' + VERSION + '（强开时长=' + (config.forceDuration || '关') + '，模型=' + (config.forceModel || '不改') + '）');
    return true;
  }

  /** 被页面顶掉时，把钩子装回来（返回被修好的名字；正常情况返回空串） */
  function rehook() {
    if (!hooks.patchedFetch) return '';
    var fixed = [];
    try {
      if (global.fetch !== hooks.patchedFetch) { global.fetch = hooks.patchedFetch; fixed.push('fetch'); }
      if (hooks.xhrProto && hooks.xhrProto.open !== hooks.patchedOpen) { hooks.xhrProto.open = hooks.patchedOpen; fixed.push('xhr-open'); }
      if (hooks.xhrProto && hooks.xhrProto.send !== hooks.patchedSend) { hooks.xhrProto.send = hooks.patchedSend; fixed.push('xhr-send'); }
    } catch (e) { /* 忽略 */ }
    return fixed.join(',');
  }

  // ───────────────────────── 对外 API ─────────────────────────
  var api = {
    __dolaKitInstalled: true,
    version: VERSION,

    /** 配置（随时可调）：DolaKit.setup({ forceDuration: 30 }) */
    setup: function (opts) {
      if (opts && typeof opts === 'object') {
        for (var k in opts) { if (Object.prototype.hasOwnProperty.call(opts, k)) config[k] = opts[k]; }
      }
      if ((config.forceDuration || config.forceModel) && !installed) install();
      else if (!installed) install();
      return api;
    },

    /** 采集到的结果（新的在前）。DolaKit.results() / DolaKit.results('video') */
    results: function (kind) {
      var list = results.filter(function (it) { return !kind || it.kind === kind; });
      return list.slice();
    },
    latest: function (kind) { return api.results(kind)[0] || null; },
    /** 只拿"有无水印地址"的那些 */
    unwatermarked: function () {
      return results.filter(function (it) { return it.unwatermarked; }).slice();
    },
    onResult: function (fn) {
      if (typeof fn !== 'function') return function () {};
      listeners.push(fn);
      return function () {
        var i = listeners.indexOf(fn);
        if (i >= 0) listeners.splice(i, 1);
      };
    },
    clear: function () { results = []; byKey = {}; state.count = 0; return api; },

    /** 手动喂响应（自己抓包的程序可以直接用） */
    harvest: harvest,
    /** 手动解一个 base64 main_url */
    decodeMainUrl: decodeMainUrl,
    /** 手动解析 video_model 字符串 → 最高档无水印直链 */
    pickVideoFromModel: pickVideoFromModel,
    /** 手动把一段请求体按当前配置改写（返回改后的文本；不改动就原样返回） */
    patchBody: function (body, url) { return maybePatch(String(url || ''), String(body || '')); },

    rehook: rehook,
    state: function () {
      return {
        version: VERSION,
        installed: installed,
        repack: state.repack,
        hits: { duration: state.hits.duration, model: state.hits.model, text: state.hits.text, camera: state.hits.camera, requests: state.hits.requests },
        lastHit: state.lastHit,
        lastWhy: state.lastWhy,
        lastUrl: state.lastUrl,
        results: results.length,
        config: {
          forceDuration: config.forceDuration,
          forceModel: config.forceModel,
          injectCameraFixed: config.injectCameraFixed,
          harvest: config.harvest,
          lock: config.lock
        }
      };
    }
  };

  global[NS] = api;
  install();
})(typeof window !== 'undefined' ? window : this);
