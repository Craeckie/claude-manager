// Interop check for the synced own-words format (idea 789), run by redact/tests.py.
//   node sync_vector_check.cjs            check sync-vector.json against static/js/redact-sync.js
//   node sync_vector_check.cjs --generate print a fresh vector (only when the format changes)
"use strict";
const fs = require("fs");
const path = require("path");
const assert = require("assert");
const Core = require(path.join(__dirname, "..", "..", "static", "js", "redact-sync.js"));

const vectorPath = path.join(__dirname, "sync-vector.json");

async function rawKeyHex(key) {
  return Buffer.from(await crypto.subtle.exportKey("raw", key)).toString("hex");
}

async function generate() {
  const v = {
    passphrase: "correct horse battery staple",
    entries: [
      { type: "word", value: "MusicBox", enabled: true },
      { type: "regex", value: "desk\\d+", enabled: false },
      { type: "word", value: "Zoë Example", enabled: true },
    ],
  };
  const salt = Core.randomBytes(16), iv = Core.randomBytes(12);
  const key = await Core.deriveKey(v.passphrase, salt, Core.ITERATIONS, true);
  v.key_hex = await rawKeyHex(key);
  v.envelope = await Core.encrypt(key, salt, Core.ITERATIONS, v.entries, iv);
  process.stdout.write(JSON.stringify(v, null, 2) + "\n");
}

async function check() {
  const v = JSON.parse(fs.readFileSync(vectorPath, "utf8"));
  const env = v.envelope;
  const salt = Core.fromB64(env.salt);
  const key = await Core.deriveKey(v.passphrase, salt, env.iter, true);
  assert.strictEqual(await rawKeyHex(key), v.key_hex, "derived key");
  assert.deepStrictEqual(await Core.decrypt(key, env), v.entries, "decrypt");
  const again = await Core.encrypt(key, salt, env.iter, v.entries, Core.fromB64(env.iv));
  assert.deepStrictEqual(again, env, "encrypt with the vector's iv");
  const wrong = await Core.deriveKey(v.passphrase + "x", salt, env.iter, true);
  await assert.rejects(Core.decrypt(wrong, env), "wrong passphrase must fail the tag check");
  console.log("sync vector ok");
}

(process.argv.includes("--generate") ? generate() : check()).catch((e) => {
  console.error(e);
  process.exit(1);
});
