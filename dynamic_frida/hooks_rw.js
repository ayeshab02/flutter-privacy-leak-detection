/*
 * hooks_rw.js - real-world variant of hooks.js (adds doubles in channel payloads, DNS lookups with thread names,
 *               and Java HTTPS plaintext at Conscrypt's SSL_write). Base description:
 * hooks.js - dynamic half of the thesis tool (runs inside each benchmark app through the Frida gadget, script mode).
 * Frida 17: the Java bridge is bundled into this script with frida-compile (Frida 16's bridge crashed on Android 15's ART).
 *
 * It records three kinds of runtime events and writes each one to logcat as one JSON line with the tag FLUTTERDYN:
 *   ch   platform-channel messages between Java/Kotlin and Dart (FlutterJNI, which R8 does not rename because the
 *        Flutter engine calls it from native code): channel name, direction and the readable strings in the message
 *   net  plaintext HTTP requests leaving the app, seen at the C library (send, sendto, write). This covers both
 *        Java networking (HttpURLConnection) and Dart's own HTTP client, which never calls Java
 *   log  messages written to the Android log by the app (liblog __android_log_buf_write)
 *
 * The script does not know the canary. The laptop-side script (run_dynamic.py) matches the canary afterwards,
 * so the same patched APK works wherever the phone is.
 */
import Java from 'frida-java-bridge';

function exp(lib, name) {
  var m = Process.findModuleByName(lib);
  return m ? m.findExportByName(name) : null;
}

var TAG = 'FLUTTERDYN';
var MAXTXT = 1500;
var logWrite = new NativeFunction(exp('liblog.so', '__android_log_write'), 'int', ['int', 'pointer', 'pointer']);
var tagPtr = Memory.allocUtf8String(TAG);

function emit(obj) {
  try {
    var s = JSON.stringify(obj);
    if (s.length > 3800) s = s.substring(0, 3800);
    logWrite(4, tagPtr, Memory.allocUtf8String(s));
  } catch (e) { /* never break the app */ }
}

function printable(bytes) {
  // bytes: JS array of numbers 0..255 -> readable strings of 3+ characters (UTF-8 kept as is for ASCII range)
  var out = [], cur = '';
  for (var i = 0; i < bytes.length; i++) {
    var b = bytes[i] & 0xff;
    if (b >= 0x20 && b < 0x7f) { cur += String.fromCharCode(b); }
    else { if (cur.length >= 3) out.push(cur); cur = ''; }
  }
  if (cur.length >= 3) out.push(cur);
  return out;
}

function doubles(bytes) {
  // StandardMessageCodec stores doubles as 8-byte little-endian values; keep plausible coordinates (|v| <= 180, fractional)
  var out = [];
  if (bytes.length < 8) return out;
  var buf = new ArrayBuffer(8), dv = new DataView(buf);
  for (var i = 0; i + 8 <= bytes.length; i++) {
    for (var k = 0; k < 8; k++) dv.setUint8(k, bytes[i + k]);
    var v = dv.getFloat64(0, true);
    if (isFinite(v) && Math.abs(v) <= 180 && Math.abs(v) >= 1 && Math.abs(v - Math.round(v)) > 1e-6 && out.length < 20) out.push(Number(v.toFixed(6)));
  }
  return out;
}

emit({ t: 'start', pid: Process.id });

// ------------------------------------------------------------------ network: libc send / sendto / write
var HTTP_START = /^(GET|POST|PUT|PATCH|DELETE|HEAD) \S+ HTTP\/1\.[01]/;
var httpFds = {};   // fd -> number of follow-up chunks still to record (request body sent separately)

function peekAscii(buf, len, n) {
  var m = Math.min(len, n), s = '';
  for (var i = 0; i < m; i++) {
    var b = buf.add(i).readU8();
    if (b === 0) break;
    s += String.fromCharCode(b);
  }
  return s;
}

function onWrite(fd, buf, len, via) {
  if (len <= 0 || buf.isNull()) return;
  var head = peekAscii(buf, len, 8);
  var isStart = /^(GET |POST|PUT |PATC|DELE|HEAD)/.test(head);
  if (!isStart && !(fd in httpFds)) return;
  var n = Math.min(len, MAXTXT);
  var bytes = new Uint8Array(buf.readByteArray(n));
  var txt = printable(bytes).join('\n');
  if (isStart && HTTP_START.test(txt)) {
    httpFds[fd] = 4;
    var ua = (txt.match(/User-Agent: ([^\n]*)/i) || [null, ''])[1];
    emit({ t: 'net', kind: 'request', fd: fd, via: via, thread: threadName(), line: txt.split('\n')[0], ua: ua, txt: txt });
  } else if (fd in httpFds) {
    httpFds[fd] -= 1;
    if (httpFds[fd] <= 0) delete httpFds[fd];
    emit({ t: 'net', kind: 'body', fd: fd, via: via, txt: txt });
  }
}

['send', 'sendto'].forEach(function (name) {
  var p = exp('libc.so', name);
  if (p) Interceptor.attach(p, {
    onEnter: function (a) { onWrite(a[0].toInt32(), a[1], a[2].toInt32(), name); }
  });
});
var pWrite = exp('libc.so', 'write');
if (pWrite) Interceptor.attach(pWrite, {
  onEnter: function (a) { onWrite(a[0].toInt32(), a[1], a[2].toInt32(), 'write'); }
});
var pClose = exp('libc.so', 'close');
if (pClose) Interceptor.attach(pClose, {
  onEnter: function (a) { var fd = a[0].toInt32(); if (fd in httpFds) delete httpFds[fd]; }
});

// ------------------------------------------------------------------ thread names (Dart vs Java side)
var threadNames = {};
function threadName() {
  var id = Process.getCurrentThreadId();
  if (!(id in threadNames)) {
    try { Process.enumerateThreads().forEach(function (th) { threadNames[th.id] = th.name || ''; }); } catch (e) { }
    if (!(id in threadNames)) threadNames[id] = '';
  }
  return threadNames[id];
}

// ------------------------------------------------------------------ DNS lookups: which hosts the app contacts, from which thread
var pGai = exp('libc.so', 'getaddrinfo');
if (pGai) Interceptor.attach(pGai, {
  onEnter: function (a) {
    try { if (!a[0].isNull()) emit({ t: 'dns', host: a[0].readUtf8String(), thread: threadName() }); } catch (e) { }
  }
});

// ------------------------------------------------------------------ Java HTTPS: plaintext at Conscrypt's SSL_write (system libssl.so)
var tlsHooked = false;
function hookTls() {
  if (tlsHooked) return;
  var m = Process.findModuleByName('libssl.so');
  if (!m) return;
  var w = m.findExportByName('SSL_write');
  if (!w) return;
  tlsHooked = true;
  Interceptor.attach(w, {
    onEnter: function (a) {
      try {
        var n = a[2].toInt32();
        if (n <= 0) return;
        var bytes = new Uint8Array(a[1].readByteArray(Math.min(n, MAXTXT)));
        var txt = printable(bytes).join('\n');
        var first = txt.split('\n')[0];
        emit({ t: 'tls', lib: m.path, thread: threadName(), n: n, line: first.substring(0, 200), txt: txt });
      } catch (e) { }
    }
  });
  emit({ t: 'tls_hooked', lib: m.path });
}
hookTls();
try { Process.attachModuleObserver({ onAdded: function (mod) { if (mod.name === 'libssl.so') hookTls(); } }); }
catch (e) { var tries = 0; var iv = setInterval(function () { hookTls(); if (tlsHooked || ++tries > 60) clearInterval(iv); }, 1000); }

// ------------------------------------------------------------------ log sink: liblog
var pLog = exp('liblog.so', '__android_log_buf_write');
if (pLog) Interceptor.attach(pLog, {
  onEnter: function (a) {
    try {
      var tag = a[2].isNull() ? '' : a[2].readUtf8String();
      if (tag === TAG) return;
      var msg = a[3].isNull() ? '' : a[3].readUtf8String();
      if (msg.length > MAXTXT) msg = msg.substring(0, MAXTXT);
      emit({ t: 'log', prio: a[1].toInt32(), tag: tag, msg: msg });
    } catch (e) { }
  }
});

// ------------------------------------------------------------------ platform channels: FlutterJNI
function bufStrings(bb, size) {
  // reads the message bytes without moving the buffer: absolute get(index) on a java.nio.ByteBuffer.
  // Java -> Dart messages pass their length separately (size); Dart -> Java buffers run from position to limit.
  if (bb === null) return { n: 0, s: [] };
  try {
    var b = Java.cast(bb, Java.use('java.nio.ByteBuffer'));
    // position()/limit() are called through java.nio.Buffer: on some buffer classes the ByteBuffer wrapper
    // only exposes the setter overloads (int), which failed on real apps
    var B = Java.use('java.nio.Buffer');
    var bv = Java.cast(bb, B);
    var start = (size === undefined) ? B.position.overload().call(bv) : 0;
    var len = (size === undefined) ? B.limit.overload().call(bv) - start : size;
    var n = Math.min(len, MAXTXT);
    var getAt = b.get.overload('int');
    var js = [];
    for (var i = 0; i < n; i++) js.push(getAt.call(b, start + i) & 0xff);
    return { n: len, s: printable(js), d: doubles(js) };
  } catch (e) { return { n: -1, s: ['<read error ' + e + '>'] }; }
}

var replyChannel = {};   // replyId of a Dart->Java call -> channel name (to label the Java reply)

Java.perform(function () {
  var J;
  try { J = Java.use('io.flutter.embedding.engine.FlutterJNI'); }
  catch (e) { emit({ t: 'error', where: 'FlutterJNI not found', e: '' + e }); return; }

  // Dart -> Java (a Dart invokeMethod / send / listen arriving at a Java handler)
  try {
    J.handlePlatformMessage.implementation = function (channel, message, replyId, messageData) {
      var b = bufStrings(message);
      replyChannel[replyId] = channel;
      emit({ t: 'ch', dir: 'dart->java', ch: '' + channel, reply: replyId, n: b.n, s: b.s, d: b.d });
      return this.handlePlatformMessage(channel, message, replyId, messageData);
    };
  } catch (e) { emit({ t: 'error', where: 'handlePlatformMessage', e: '' + e }); }

  // Java -> Dart (a message or stream event sent by Java, e.g. an EventChannel event)
  try {
    J.dispatchPlatformMessage.implementation = function (channel, message, position, responseId) {
      var b = bufStrings(message, position);
      emit({ t: 'ch', dir: 'java->dart', ch: '' + channel, n: b.n, s: b.s, d: b.d });
      return this.dispatchPlatformMessage(channel, message, position, responseId);
    };
  } catch (e) { emit({ t: 'error', where: 'dispatchPlatformMessage', e: '' + e }); }

  // Java's reply to a Dart call (e.g. result.success(location))
  try {
    J.invokePlatformMessageResponseCallback.implementation = function (responseId, message, position) {
      var b = bufStrings(message, position);
      emit({ t: 'ch', dir: 'java->dart(reply)', ch: '' + (replyChannel[responseId] || '?'), reply: responseId, n: b.n, s: b.s, d: b.d });
      return this.invokePlatformMessageResponseCallback(responseId, message, position);
    };
  } catch (e) { emit({ t: 'error', where: 'invokePlatformMessageResponseCallback', e: '' + e }); }

  // Dart's reply to a Java call
  try {
    J.handlePlatformMessageResponse.implementation = function (replyId, reply) {
      var b = bufStrings(reply);
      emit({ t: 'ch', dir: 'dart->java(reply)', reply: replyId, n: b.n, s: b.s, d: b.d });
      return this.handlePlatformMessageResponse(replyId, reply);
    };
  } catch (e) { emit({ t: 'error', where: 'handlePlatformMessageResponse', e: '' + e }); }

  emit({ t: 'ready' });
});
