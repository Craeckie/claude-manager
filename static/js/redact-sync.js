// Synced own words for the /redact/ screen (idea 789).
//
// The list of own words and regexes is kept on the server as ciphertext only: this file
// derives an AES-256 key from a passphrase (PBKDF2-HMAC-SHA256) and encrypts the list with
// AES-256-GCM before it leaves the browser. The server never sees the passphrase or the
// key. Format v1 -- the log-uploader app implements the same, from docs/redact.md:
//   stored envelope  {"v":1,"kdf":"pbkdf2-sha256","iter":600000,"salt":b64,"iv":b64,"ct":b64}
//   plain text       {"v":1,"entries":[{"type":"word"|"regex","value":"…","enabled":true}]}
//   AES-GCM          12-byte IV fresh on every write, AAD "redact-entries-v1", 128-bit tag
//
// The derived key is kept per browser as a non-extractable CryptoKey in IndexedDB, next to
// the salt it belongs to. There is no merging: the server copy is the one list, and every
// change replaces it whole (If-Match); a 412 means another device wrote first, and the page
// reloads the server's list instead of retrying.
//
// The top half (Core) has no DOM, so node can load this file for the interop check
// (redact/testdata/sync-vector.json, run by redact/tests.py).
(function (root) {
  "use strict";

  var subtle = root.crypto && root.crypto.subtle;
  var ITERATIONS = 600000;
  var AAD = "redact-entries-v1";
  var enc = new TextEncoder();
  var dec = new TextDecoder();

  function toB64(bytes) {
    var bin = "";
    new Uint8Array(bytes).forEach(function (b) { bin += String.fromCharCode(b); });
    return btoa(bin);
  }

  function fromB64(s) {
    var bin = atob(s);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function randomBytes(n) {
    var b = new Uint8Array(n);
    root.crypto.getRandomValues(b);
    return b;
  }

  // extractable is false in the browser; the interop check passes true to compare bytes.
  function deriveKey(passphrase, salt, iterations, extractable) {
    return subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveKey"])
      .then(function (base) {
        return subtle.deriveKey(
          { name: "PBKDF2", hash: "SHA-256", salt: salt, iterations: iterations },
          base, { name: "AES-GCM", length: 256 }, !!extractable, ["encrypt", "decrypt"]);
      });
  }

  // -> envelope object. iv is for the interop check only; normally a fresh random one.
  function encrypt(key, salt, iterations, entries, iv) {
    iv = iv || randomBytes(12);
    var plain = enc.encode(JSON.stringify({ v: 1, entries: entries }));
    return subtle.encrypt({ name: "AES-GCM", iv: iv, additionalData: enc.encode(AAD) }, key, plain)
      .then(function (ct) {
        return {
          v: 1, kdf: "pbkdf2-sha256", iter: iterations,
          salt: toB64(salt), iv: toB64(iv), ct: toB64(ct),
        };
      });
  }

  // -> the entries list. Rejects (wrong key / damaged copy) when the GCM tag does not check.
  function decrypt(key, envelope) {
    return subtle.decrypt(
      { name: "AES-GCM", iv: fromB64(envelope.iv), additionalData: enc.encode(AAD) },
      key, fromB64(envelope.ct)
    ).then(function (plain) {
      var data = JSON.parse(dec.decode(plain));
      if (!data || data.v !== 1 || !Array.isArray(data.entries)) throw new Error("unknown format");
      return data.entries;
    });
  }

  var Core = {
    ITERATIONS: ITERATIONS, AAD: AAD, toB64: toB64, fromB64: fromB64, randomBytes: randomBytes,
    deriveKey: deriveKey, encrypt: encrypt, decrypt: decrypt,
  };
  root.RedactSyncCore = Core;
  if (typeof module !== "undefined" && module.exports) module.exports = Core;

  // ---- the page ------------------------------------------------------------------------

  if (typeof document === "undefined") return;
  var own = root.RedactOwn; // set by redact.js, which loads first
  var box = document.getElementById("redact-sync");
  if (!own || !box) return;
  box.hidden = false;

  var url = box.dataset.url;
  var csrf = box.dataset.csrf;
  var statusEl = document.getElementById("redact-sync-status");
  var msgEl = document.getElementById("redact-sync-msg");
  var btn = {
    setup: document.getElementById("redact-sync-setup"),
    unlock: document.getElementById("redact-sync-unlock"),
    change: document.getElementById("redact-sync-change"),
    forget: document.getElementById("redact-sync-forget"),
    reset: document.getElementById("redact-sync-reset"),
  };
  var passBox = document.getElementById("redact-sync-passbox");
  var pass1 = document.getElementById("redact-sync-pass");
  var pass2 = document.getElementById("redact-sync-pass2");
  var pass2Row = document.getElementById("redact-sync-pass2-row");
  var passGo = document.getElementById("redact-sync-go");
  var passCancel = document.getElementById("redact-sync-cancel");
  var diffBox = document.getElementById("redact-sync-diff");
  var diffText = document.getElementById("redact-sync-diff-text");
  var diffReplace = document.getElementById("redact-sync-replace");
  var diffCancel = document.getElementById("redact-sync-diff-cancel");

  // state: "none" (nothing stored), "locked", "unlocked", "offline", "unsupported"
  var st = { state: "", etag: null, envelope: null, key: null, salt: null, iter: null, when: null };
  var passMode = ""; // "setup" | "unlock" | "change"
  var pending = null; // {key, envelope, etag, entries} while the diff is shown

  // ---- IndexedDB: one record {id:"key", key: CryptoKey, salt: b64, iter} ----

  function idb() {
    return new Promise(function (resolve, reject) {
      var req = root.indexedDB.open("redact-sync", 1);
      req.onupgradeneeded = function () { req.result.createObjectStore("keys", { keyPath: "id" }); };
      req.onsuccess = function () { resolve(req.result); };
      req.onerror = function () { reject(req.error); };
    });
  }

  function idbDo(mode, fn) {
    return idb().then(function (db) {
      return new Promise(function (resolve, reject) {
        var tx = db.transaction("keys", mode);
        var req = fn(tx.objectStore("keys"));
        tx.oncomplete = function () { db.close(); resolve(req && req.result); };
        tx.onerror = function () { db.close(); reject(tx.error); };
      });
    });
  }

  function loadKey() { return idbDo("readonly", function (s) { return s.get("key"); }).catch(function () { return null; }); }
  function saveKey(key, salt, iter) { return idbDo("readwrite", function (s) { return s.put({ id: "key", key: key, salt: salt, iter: iter }); }); }
  function forgetKey() { return idbDo("readwrite", function (s) { return s.delete("key"); }).catch(function () {}); }

  // ---- server ----

  function getEnvelope() {
    return fetch(url, { headers: { Accept: "application/json" }, cache: "no-store" }).then(function (resp) {
      if (resp.status === 404) return null;
      if (!resp.ok) throw new Error("server answered " + resp.status);
      return resp.json().then(function (env) { return { envelope: env, etag: resp.headers.get("ETag") }; });
    });
  }

  function send(method, body, precondition) {
    var headers = { "X-CSRFToken": csrf };
    if (body) headers["Content-Type"] = "application/json";
    Object.keys(precondition).forEach(function (k) { headers[k] = precondition[k]; });
    return fetch(url, { method: method, headers: headers, body: body ? JSON.stringify(body) : undefined });
  }

  // ---- rendering ----

  function show(el, on) { el.hidden = !on; }

  function render() {
    var s = st.state;
    var text = {
      none: "Not synced. Set up sync to keep this list on the server, encrypted with a passphrase only you know.",
      locked: "Synced list on the server is locked on this device. Enter the passphrase to use it here.",
      unlocked: "Synced" + (st.when ? " · " + st.when.toLocaleTimeString() : ""),
      offline: "Server not reachable; using this browser's copy of the list.",
      unsupported: "Sync needs a secure (https) page and a browser with WebCrypto and IndexedDB.",
    }[s] || "Checking sync…";
    statusEl.textContent = text;
    show(btn.setup, s === "none");
    show(btn.unlock, s === "locked");
    show(btn.change, s === "unlocked");
    show(btn.forget, s === "unlocked");
    show(btn.reset, s === "unlocked" || s === "locked");
  }

  function say(text) { msgEl.textContent = text || ""; }

  function openPass(mode) {
    passMode = mode;
    say("");
    pass1.value = "";
    pass2.value = "";
    show(pass2Row, mode !== "unlock");
    pass1.setAttribute("aria-label", mode === "change" ? "New passphrase" : "Passphrase");
    passGo.textContent = { setup: "Set up sync", unlock: "Unlock", change: "Change passphrase" }[mode];
    show(passBox, true);
    show(diffBox, false);
    pass1.focus();
  }

  function closePass() { passMode = ""; pass1.value = ""; pass2.value = ""; show(passBox, false); }

  // ---- states ----

  function becomeUnlocked(key, salt, iter, envelope, etag, entries) {
    st.state = "unlocked";
    st.key = key; st.salt = salt; st.iter = iter;
    st.envelope = envelope; st.etag = etag; st.when = new Date();
    own.replace(entries);
    render();
  }

  // Load the server copy; replaces the local list when this device holds the key.
  function refresh() {
    return Promise.all([getEnvelope(), loadKey()]).then(function (r) {
      var got = r[0], stored = r[1];
      if (!got) {
        if (stored) forgetKey(); // the server copy was reset elsewhere
        st = { state: "none" };
        render();
        return;
      }
      st.envelope = got.envelope; st.etag = got.etag;
      if (!stored || stored.salt !== got.envelope.salt || stored.iter !== got.envelope.iter) {
        st.state = "locked";
        render();
        return;
      }
      return decrypt(stored.key, got.envelope).then(function (list) {
        becomeUnlocked(stored.key, fromB64(stored.salt), stored.iter, got.envelope, got.etag, list);
      }, function () {
        st.state = "locked";
        render();
      });
    }, function () {
      st.state = "offline";
      render();
    });
  }

  function sameEntry(a, b) {
    if (a.type !== b.type) return false;
    return a.type === "word" ? a.value.toLowerCase() === b.value.toLowerCase() : a.value === b.value;
  }

  function onPassGo() {
    var p = pass1.value;
    if (passMode !== "unlock") {
      if (p.length < 12) { say("Use at least 12 characters."); return; }
      if (p !== pass2.value) { say("The two passphrases differ."); return; }
    } else if (!p) { say("Enter the passphrase."); return; }
    passGo.disabled = true;
    say(passMode === "unlock" ? "Unlocking…" : "Encrypting…");
    var job = passMode === "unlock" ? unlock(p) : writeNewKey(p, passMode);
    job.then(function () {}, function (err) { say(String(err && err.message || err)); })
      .then(function () { passGo.disabled = false; });
  }

  function unlock(p) {
    var env = st.envelope;
    var salt = fromB64(env.salt);
    return deriveKey(p, salt, env.iter).then(function (key) {
      return decrypt(key, env).then(function (list) {
        closePass();
        var missing = own.get().filter(function (local) {
          return !list.some(function (remote) { return sameEntry(local, remote); });
        });
        if (!missing.length) return adopt({ key: key, salt: salt, envelope: env, etag: st.etag, entries: list });
        pending = { key: key, salt: salt, envelope: env, etag: st.etag, entries: list };
        diffText.value = missing.map(function (e) { return (e.type === "regex" ? "Regex: " : "Word: ") + e.value; }).join("\n");
        diffText.rows = Math.min(10, Math.max(2, missing.length));
        say("");
        show(diffBox, true);
      }, function () {
        throw new Error("Wrong passphrase.");
      });
    });
  }

  function adopt(p) {
    return saveKey(p.key, p.envelope.salt, p.envelope.iter).then(function () {
      becomeUnlocked(p.key, p.salt, p.envelope.iter, p.envelope, p.etag, p.entries);
      say("Unlocked. This device now uses the synced list.");
    });
  }

  // Set up (first write) or change the passphrase: new salt, the current list re-encrypted.
  function writeNewKey(p, mode) {
    var salt = randomBytes(16);
    var entries = own.get();
    return deriveKey(p, salt, ITERATIONS).then(function (key) {
      return encrypt(key, salt, ITERATIONS, entries).then(function (env) {
        var pre = mode === "setup" ? { "If-None-Match": "*" } : { "If-Match": st.etag };
        return send("PUT", env, pre).then(function (resp) {
          if (resp.status === 412) {
            closePass();
            return refresh().then(function () {
              throw new Error(mode === "setup"
                ? "Another device set up sync first — enter its passphrase instead."
                : "Changed on another device — reloaded. Change the passphrase again.");
            });
          }
          if (!resp.ok) throw new Error("Not saved: server answered " + resp.status);
          return saveKey(key, env.salt, ITERATIONS).then(function () {
            closePass();
            becomeUnlocked(key, salt, ITERATIONS, env, resp.headers.get("ETag"), entries);
            say(mode === "setup" ? "Sync set up." : "Passphrase changed. Other devices ask for the new one.");
          });
        });
      });
    });
  }

  // redact.js calls this for every add, toggle and delete while sync is unlocked.
  // Resolves true when the server took the new list, false when the change was not made.
  function write(next) {
    say("");
    return encrypt(st.key, st.salt, st.iter, next).then(function (env) {
      return send("PUT", env, { "If-Match": st.etag });
    }).then(function (resp) {
      if (resp.status === 412) {
        return refresh().then(function () {
          say("Changed on another device — reloaded. Make your change again.");
          return false;
        });
      }
      if (!resp.ok) { say("Not saved: server answered " + resp.status + "."); return false; }
      return resp.json().then(function () {
        st.etag = resp.headers.get("ETag");
        st.when = new Date();
        render();
        return true;
      });
    }, function (err) {
      say("Not saved: " + (err && err.message || err) + ".");
      return false;
    });
  }

  own.sync = { active: function () { return st.state === "unlocked"; }, write: write };

  if (!subtle || !root.indexedDB) {
    st.state = "unsupported";
    render();
    return;
  }

  btn.setup.addEventListener("click", function () { openPass("setup"); });
  btn.unlock.addEventListener("click", function () { openPass("unlock"); });
  btn.change.addEventListener("click", function () { openPass("change"); });
  btn.forget.addEventListener("click", function () {
    forgetKey().then(function () {
      st.key = null;
      st.state = "locked";
      render();
      say("Forgotten on this device. The list stays here as the last synced copy.");
    });
  });
  btn.reset.addEventListener("click", function () {
    if (!root.confirm("Delete the synced list from the server? Every device keeps its own copy, " +
                      "but stops syncing. Use this if the passphrase is lost.")) return;
    send("DELETE", null, { "If-Match": st.etag }).then(function (resp) {
      if (resp.status === 412) return refresh().then(function () { say("Changed on another device — reloaded."); });
      if (!resp.ok && resp.status !== 404) { say("Not reset: server answered " + resp.status + "."); return; }
      return forgetKey().then(function () {
        st = { state: "none" };
        render();
        say("Server copy deleted.");
      });
    }, function (err) { say("Not reset: " + err + "."); });
  });
  passGo.addEventListener("click", onPassGo);
  passCancel.addEventListener("click", function () { closePass(); say(""); });
  [pass1, pass2].forEach(function (el) {
    el.addEventListener("keydown", function (e) {
      if (e.key === "Enter") { e.preventDefault(); onPassGo(); }
    });
  });
  diffReplace.addEventListener("click", function () {
    var p = pending;
    pending = null;
    show(diffBox, false);
    if (p) adopt(p).catch(function (err) { say(String(err)); });
  });
  diffCancel.addEventListener("click", function () {
    pending = null;
    show(diffBox, false);
    say("Nothing changed; this device stays unsynced.");
  });

  render();
  refresh();
})(typeof window !== "undefined" ? window : globalThis);
