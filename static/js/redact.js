// The /redact/ screen (templates/redact/index.html): drop files, paste text, own words.
//
// Nothing here ever sees a stored copy of the text: the pasted text goes to the server as a
// raw body (preview or upload), exactly like a dropped file. The user's own words and
// regexes live in this browser's localStorage and travel as the X-Redact-Terms /
// X-Redact-Patterns headers of each request (base64 of a UTF-8 JSON list), like the
// log-uploader app. The server never stores or logs them in plain text; with sync set up
// (static/js/redact-sync.js, idea 789) it keeps an encrypted copy, localStorage is the
// cache, and every change goes through window.RedactOwn.sync.write first.
(function () {
  "use strict";

  var dropzone = document.getElementById("redact-dropzone");
  if (!dropzone) return;

  var fileInput = document.getElementById("redact-file-input");
  var results = document.getElementById("redact-results");
  var caseInput = document.getElementById("redact-case");
  var hostsInput = document.getElementById("redact-hosts");
  var csrf = dropzone.dataset.csrf;

  var STORAGE_KEY = "redact.custom-entries";
  var MAX_LENGTH = 1024; // the server's limit; it answers 400 for more

  // ---- own words and regexes --------------------------------------------------------

  var entries = loadEntries();

  function normalize(raw) {
    if (!Array.isArray(raw)) return [];
    return raw.filter(function (e) {
      return e && (e.type === "word" || e.type === "regex") &&
        typeof e.value === "string" && e.value.trim() !== "";
    }).map(function (e) {
      return { type: e.type, value: e.value, enabled: e.enabled !== false };
    });
  }

  function loadEntries() {
    try {
      return normalize(JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]"));
    } catch (e) {
      return []; // damaged storage gives an empty list, not a broken page
    }
  }

  function saveEntries() {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(entries)); } catch (e) { /* private mode */ }
  }

  // Every add, toggle and delete: applied to a copy, sent to the synced copy first when
  // sync is unlocked (the server replaces its list whole), and kept only if that worked.
  function change(mutate) {
    var next = entries.map(function (e) { return { type: e.type, value: e.value, enabled: e.enabled }; });
    mutate(next);
    var sync = window.RedactOwn.sync;
    var ok = sync && sync.active() ? sync.write(next) : Promise.resolve(true);
    return ok.then(function (done) {
      if (done) { entries = next; saveEntries(); }
      renderEntries();
      return done;
    });
  }

  window.RedactOwn = {
    get: function () { return entries.slice(); },
    replace: function (list) { entries = normalize(list); saveEntries(); renderEntries(); },
    sync: null,
  };

  function b64Json(list) {
    var bytes = new TextEncoder().encode(JSON.stringify(list));
    var bin = "";
    bytes.forEach(function (b) { bin += String.fromCharCode(b); });
    return btoa(bin);
  }

  // The headers for the enabled entries, or for an explicit {terms, patterns} (the regex check).
  function entryHeaders(only) {
    var terms, patterns;
    if (only) {
      terms = only.terms || [];
      patterns = only.patterns || [];
    } else {
      var on = entries.filter(function (e) { return e.enabled; });
      terms = on.filter(function (e) { return e.type === "word"; }).map(function (e) { return e.value; });
      patterns = on.filter(function (e) { return e.type === "regex"; }).map(function (e) { return e.value; });
    }
    var headers = {};
    if (terms.length) headers["X-Redact-Terms"] = b64Json(terms);
    if (patterns.length) headers["X-Redact-Patterns"] = b64Json(patterns);
    return headers;
  }

  function wordProblem(value) {
    var v = value.trim();
    if (!v) return "Enter a word or phrase.";
    if (v.length > MAX_LENGTH) return "Longer than " + MAX_LENGTH + " characters.";
    if (/[\r\n]/.test(v)) return "A word or phrase stays on one line.";
    if (entries.some(function (e) { return e.type === "word" && e.value.toLowerCase() === v.toLowerCase(); }))
      return "That word is already in the list.";
    return "";
  }

  function patternProblem(value) {
    if (!value.trim()) return "Enter a regular expression.";
    if (value.length > MAX_LENGTH) return "Longer than " + MAX_LENGTH + " characters.";
    if (/[\r\n]/.test(value)) return "An expression stays on one line.";
    if (entries.some(function (e) { return e.type === "regex" && e.value === value; }))
      return "That expression is already in the list.";
    return "";
  }

  // A regex is saved only after the server accepted it: a preview of a tiny text with
  // just that pattern. Resolves to "" when fine, else the server's message.
  function serverPatternProblem(pattern) {
    var headers = entryHeaders({ patterns: [pattern] });
    headers["Content-Type"] = "application/octet-stream";
    headers["X-CSRFToken"] = csrf;
    return fetch(previewUrl() + "?profile=default", { method: "POST", headers: headers, body: "x\n" })
      .then(function (resp) {
        if (resp.ok) return "";
        return resp.json().then(function (j) { return j.error || String(resp.status); },
                                function () { return String(resp.status); });
      });
  }

  var ownSection = document.getElementById("redact-own");
  var ownList = document.getElementById("redact-own-list");
  var ownCount = document.getElementById("redact-own-count");
  var ownForm = document.getElementById("redact-own-form");
  var ownKind = document.getElementById("redact-own-kind");
  var ownValue = document.getElementById("redact-own-value");
  var ownError = document.getElementById("redact-own-error");
  var ownAdd = document.getElementById("redact-own-add");

  function renderEntries() {
    if (!ownList) return;
    ownList.textContent = "";
    entries.forEach(function (entry, i) {
      var li = document.createElement("li");
      var label = document.createElement("label");
      var box = document.createElement("input");
      box.type = "checkbox";
      box.checked = entry.enabled;
      box.addEventListener("change", function () {
        var on = box.checked;
        box.disabled = true;
        change(function (list) { list[i].enabled = on; });
      });
      var kind = document.createElement("span");
      kind.className = "redact-own-kind";
      kind.textContent = entry.type === "regex" ? "Regex" : "Word";
      var code = document.createElement("code");
      code.textContent = entry.value;
      label.appendChild(box);
      label.appendChild(kind);
      label.appendChild(code);
      var del = document.createElement("button");
      del.type = "button";
      del.textContent = "Delete";
      del.setAttribute("aria-label", "Delete " + entry.value);
      del.addEventListener("click", function () {
        del.disabled = true;
        change(function (list) { list.splice(i, 1); });
      });
      li.appendChild(label);
      li.appendChild(del);
      ownList.appendChild(li);
    });
    renderCount();
  }

  function renderCount() {
    if (!ownCount) return;
    var on = entries.filter(function (e) { return e.enabled; }).length;
    ownCount.textContent = entries.length ? "(" + on + " of " + entries.length + " on)" : "(none)";
  }

  // Not a <form>: it sits inside the page's own paste form, and forms do not nest.
  // Enter in the field adds the entry instead of submitting that outer form.
  function addEntry() {
    ownError.textContent = "";
    var isRegex = ownKind.value === "regex";
    var value = isRegex ? ownValue.value : ownValue.value.trim();
    var problem = isRegex ? patternProblem(value) : wordProblem(value);
    if (problem) { ownError.textContent = problem; return; }
    var add = function () {
      return change(function (list) {
        list.push({ type: isRegex ? "regex" : "word", value: value, enabled: true });
      }).then(function (done) {
        if (!done) return;
        ownValue.value = "";
        ownValue.focus();
      });
    };
    ownAdd.disabled = true;
    var checked = isRegex ? serverPatternProblem(value) : Promise.resolve("");
    checked.then(function (msg) {
      if (msg) ownError.textContent = "Not saved: " + msg;
      else return add();
    }, function (err) {
      ownError.textContent = "Not saved: could not check the expression (" + err + ")";
    }).then(function () {
      ownAdd.disabled = false;
    });
  }

  if (ownForm) {
    ownSection.hidden = false;
    ownAdd.addEventListener("click", addEntry);
    ownValue.addEventListener("keydown", function (e) {
      if (e.key === "Enter") { e.preventDefault(); addEntry(); }
    });
    renderEntries();
  }

  // ---- shared request pieces --------------------------------------------------------

  function previewUrl() { return document.getElementById("redact-paste").dataset.previewUrl; }

  function showError(prefix, message) {
    var li = document.createElement("li");
    li.className = "redact-result redact-result-error";
    var strong = document.createElement("strong");
    strong.textContent = prefix;
    li.appendChild(strong);
    li.appendChild(document.createTextNode(" " + message));
    results.insertBefore(li, results.firstChild);
  }

  // ---- Copy for agent ------------------------------------------------------------------
  // Every saved result carries data-agent-path (the file relative to the configured
  // LOG_ANALYSIS_ROOT, under REDACT_AGENT_PATH_PREFIX). The message is that path plus the
  // optional note, built here from the note field, which has no name and is never sent
  // anywhere. Without JS the result shows the path-only message in a read-only box instead
  // of this button.

  var noteField = document.getElementById("redact-note-field");
  var note = document.getElementById("redact-note");
  if (noteField) noteField.hidden = false;

  function agentMessage(path) {
    var text = "Look at the log I uploaded: " + path;
    var extra = note ? note.value.trim() : "";
    return extra ? text + "\n\n" + extra : text;
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).catch(function () { return selectCopy(text); });
    }
    return selectCopy(text);
  }

  function selectCopy(text) {
    return new Promise(function (resolve, reject) {
      var box = document.createElement("textarea");
      box.value = text;
      box.setAttribute("readonly", "");
      box.style.position = "fixed";
      box.style.opacity = "0";
      document.body.appendChild(box);
      box.select();
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (e) { /* refused */ }
      document.body.removeChild(box);
      if (ok) resolve(); else reject(new Error("copy refused"));
    });
  }

  function enhanceResults(root) {
    root.querySelectorAll(".redact-agent-copy").forEach(function (button) {
      button.hidden = false;
      var line = button.parentNode.querySelector(".redact-agent-line");
      if (line) line.hidden = true;
    });
  }
  enhanceResults(results);

  results.addEventListener("click", function (e) {
    var button = e.target.closest && e.target.closest(".redact-agent-copy");
    if (!button) return;
    var item = button.closest("[data-agent-path]");
    if (!item) return;
    copyText(agentMessage(item.dataset.agentPath)).then(function () {
      button.textContent = "Copied";
      setTimeout(function () { button.textContent = "Copy for agent"; }, 2000);
    }, function () {
      // Refused (no permission, insecure page): show the message to copy by hand.
      var line = button.parentNode.querySelector(".redact-agent-line");
      if (line) {
        line.value = agentMessage(item.dataset.agentPath);
        line.hidden = false;
        line.select();
      }
    });
  });

  // ---- fix or delete a saved log ------------------------------------------------------
  // The forms work without this; with it the page stays, and a scrub also carries the own
  // words so the server can check for them again.

  function postForm(form, headers) {
    var button = form.querySelector("button[type=submit]");
    var error = form.querySelector(".redact-action-error");
    error.textContent = "";
    button.disabled = true;
    headers["X-Requested-With"] = "fetch";
    return fetch(form.action, {
      method: "POST", headers: headers, redirect: "manual",
      body: new URLSearchParams(new FormData(form)),
    }).then(function (resp) {
      // A login wall in front of this route answers with a redirect.
      if (resp.type === "opaqueredirect") throw new Error("sign in on the start page, then try again");
      return resp.text().then(function (body) {
        if (resp.ok) return body;
        var message = "HTTP " + resp.status;
        try { message = JSON.parse(body).error || message; } catch (e) { /* not JSON */ }
        throw new Error(message);
      });
    }).catch(function (err) {
      button.disabled = false;
      error.textContent = "Failed: " + err.message;
      throw err;
    });
  }

  function scrub(form) {
    // Both headers always, empty lists included: their presence tells the server that
    // the own words were checked again.
    var headers = entryHeaders();
    headers["X-Redact-Terms"] = headers["X-Redact-Terms"] || b64Json([]);
    headers["X-Redact-Patterns"] = headers["X-Redact-Patterns"] || b64Json([]);
    var part = form.closest(".redact-leakpart");
    postForm(form, headers).then(function (html) {
      var box = document.createElement("div");
      box.innerHTML = html; // the server's template, which escapes every value
      var next = box.firstElementChild;
      var item = part.closest(".redact-result");
      part.replaceWith(next);
      if (item) item.classList.toggle("redact-result-leaky", next.hasAttribute("data-leaky"));
    }, function () {});
  }

  function removeLog(form) {
    var name = form.elements.file.value;
    var row = form.closest("#redact-case-logs li");
    var item = row || form.closest(".redact-result");
    postForm(form, {}).then(function () {
      if (row) { row.remove(); return; }
      item.textContent = "Deleted " + name + ".";
      item.removeAttribute("data-agent-path");
      item.classList.remove("redact-result-leaky");
    }, function () {});
  }

  document.addEventListener("submit", function (e) {
    var form = e.target;
    if (form.classList.contains("redact-scrub-form")) { e.preventDefault(); scrub(form); }
    else if (form.classList.contains("redact-delete-form")) { e.preventDefault(); removeLog(form); }
  });

  // ---- upload (dropped files and pasted text) -----------------------------------------

  function uploadOne(file, profile) {
    var params = new URLSearchParams({
      case: caseInput.value.trim(),
      hosts: hostsInput.value.trim(),
    });
    if (profile && profile !== "auto") params.set("profile", profile);
    var url = dropzone.dataset.uploadUrl + "?" + params.toString();
    var headers = entryHeaders();
    headers["Content-Type"] = "application/octet-stream";
    headers["X-Filename"] = file.name;
    headers["X-CSRFToken"] = csrf;
    return fetch(url, { method: "POST", headers: headers, body: file })
      .then(function (resp) {
        return resp.text().then(function (html) {
          if (!resp.ok) {
            // A 400 carries {"error": ...} (a reserved case name, an archive, a bad
            // own entry); shown as text, since it can echo what was typed into a field.
            var message = String(resp.status);
            try { message = JSON.parse(html).error || message; } catch (e) {}
            showError("Failed (" + file.name + "):", message);
            return;
          }
          results.insertAdjacentHTML("afterbegin", html);
          enhanceResults(results.firstElementChild);
          // Adopt the case the SERVER resolved, so the rest of this batch lands in
          // the same folder under the same salt. Without this each file would mint
          // its own timestamp and a drop straddling a minute tick would split across
          // two cases with two salts -- tokens that no longer correlate, which is
          // the exact failure this whole feature exists to prevent. Reading it back
          // from the response rather than computing it here also keeps the browser's
          // clock and date out of it.
          var first = results.firstElementChild;
          if (first && first.dataset.case) caseInput.value = first.dataset.case;
        });
      })
      .catch(function (err) {
        showError("Failed (" + file.name + "):", String(err));
      });
  }

  function handleFiles(files) {
    // Sequential, not Array.forEach: the first response is what fixes the case name
    // for every file after it. Firing them in parallel would race that.
    Array.prototype.reduce.call(
      files,
      function (chain, file) {
        return chain.then(function () { return uploadOne(file); });
      },
      Promise.resolve()
    );
  }

  dropzone.addEventListener("dragover", function (e) {
    e.preventDefault();
    dropzone.classList.add("redact-dropzone-active");
  });
  dropzone.addEventListener("dragleave", function () {
    dropzone.classList.remove("redact-dropzone-active");
  });
  dropzone.addEventListener("drop", function (e) {
    e.preventDefault();
    dropzone.classList.remove("redact-dropzone-active");
    if (e.dataTransfer && e.dataTransfer.files) handleFiles(e.dataTransfer.files);
  });
  fileInput.addEventListener("change", function () {
    handleFiles(fileInput.files);
    fileInput.value = "";
  });

  // ---- paste: Redact & copy, Upload ---------------------------------------------------

  var paste = document.getElementById("redact-paste");
  if (!paste) return;
  paste.hidden = false; // without JS the <noscript> paste form below is what shows

  var pasteText = document.getElementById("redact-paste-text");
  var pasteProfile = document.getElementById("redact-paste-profile");
  var clipButton = document.getElementById("redact-paste-clip");
  var clearButton = document.getElementById("redact-paste-clear");
  var previewButton = document.getElementById("redact-preview-btn");
  var uploadButton = document.getElementById("redact-upload-btn");
  var out = document.getElementById("redact-preview-out");
  var outStatus = document.getElementById("redact-preview-status");
  var outWarning = document.getElementById("redact-preview-warning");
  var outLeak = document.getElementById("redact-preview-leak");
  var outText = document.getElementById("redact-preview-text");
  var outLists = document.getElementById("redact-preview-lists");
  var copyButton = document.getElementById("redact-copy-btn");

  if (navigator.clipboard && navigator.clipboard.readText) {
    clipButton.hidden = false;
    clipButton.addEventListener("click", function () {
      navigator.clipboard.readText().then(function (t) {
        pasteText.value = t;
      }, function () {
        pasteText.focus(); // refused: the user pastes with the keyboard instead
      });
    });
  }
  clearButton.addEventListener("click", function () {
    pasteText.value = "";
    out.hidden = true;
    outText.value = "";
    outLists.textContent = "";
  });

  function needText() {
    if (pasteText.value.trim()) return true;
    pasteText.focus();
    return false;
  }

  function profileValue() { return pasteProfile.value; }

  previewButton.addEventListener("click", function () {
    if (!needText()) return;
    var params = new URLSearchParams({
      case: caseInput.value.trim(),
      hosts: hostsInput.value.trim(),
    });
    if (profileValue() !== "auto") params.set("profile", profileValue());
    var headers = entryHeaders();
    headers["Content-Type"] = "application/octet-stream";
    headers["X-CSRFToken"] = csrf;
    previewButton.disabled = true;
    fetch(previewUrl() + "?" + params.toString(), {
      method: "POST", headers: headers, body: pasteText.value,
    }).then(function (resp) {
      return resp.json().then(function (data) { return { ok: resp.ok, status: resp.status, data: data }; },
                              function () { return { ok: false, status: resp.status, data: {} }; });
    }).then(function (r) {
      showPreview(r);
    }, function (err) {
      showPreview({ ok: false, status: 0, data: { error: String(err) } });
    }).then(function () {
      previewButton.disabled = false;
    });
  });

  function showPreview(r) {
    out.hidden = false;
    outWarning.textContent = "";
    outLeak.textContent = "";
    outLeak.className = "";
    outLists.textContent = "";
    if (!r.ok) {
      outStatus.textContent = "Failed: " + (r.data.error || r.status);
      outText.value = "";
      copyButton.disabled = true;
      return;
    }
    var d = r.data;
    var total = 0;
    Object.keys(d.stats).forEach(function (k) { total += d.stats[k]; });
    var status = total + " item" + (total === 1 ? "" : "s") + " redacted in " +
      d.line_count + " line" + (d.line_count === 1 ? "" : "s");
    if (d.stats.term) {
      status += "; " + d.stats.term + " matched your own words or expressions";
    }
    outStatus.textContent = status + ". Nothing was saved.";
    if (d.warning) outWarning.textContent = "Warning: " + d.warning;
    var kinds = Object.keys(d.leak_hits || {});
    if (kinds.length) {
      outLeak.className = "redact-leak-warning";
      outLeak.textContent = "Leak check found possible unredacted material: " +
        kinds.map(function (k) { return k + ": " + d.leak_hits[k]; }).join(", ") +
        ". Review the text before sharing it.";
    } else {
      outLeak.className = "redact-leak-ok";
      outLeak.textContent = "Leak check: clean.";
    }
    showLists(d);
    outText.value = d.text;
    copyButton.disabled = false;
    copyButton.textContent = "Copy";
  }

  // The redacted words and flagged strings. textContent only: these are raw log text.
  function el(tag, text) {
    var node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function listBlock(summary, items, omitted, open) {
    var details = el("details");
    details.open = open;
    details.appendChild(summary);
    var ul = el("ul");
    items.forEach(function (parts) {
      var li = el("li");
      parts.forEach(function (p) {
        li.appendChild(typeof p === "string" ? document.createTextNode(p) : p);
      });
      ul.appendChild(li);
    });
    details.appendChild(ul);
    if (omitted) details.appendChild(el("p", "\u2026 and " + omitted + " more not listed."));
    return details;
  }

  function showLists(d) {
    var leaks = d.leaks || [];
    if (leaks.length) {
      outLists.appendChild(listBlock(el("summary", "Flagged strings"), leaks.map(function (h) {
        return ["line " + h.line + ", " + h.kind + ": ", el("code", h.value)];
      }), d.leaks_omitted, true));
    }
    var redacted = d.redacted || [];
    if (!redacted.length) return;
    outLists.appendChild(el("p", "Redacted words"));
    // The server's stats order: most frequent kind first.
    var total = function (kind) { return d.stats[kind] || 0; };
    var kinds = [];
    var byKind = new Map();
    redacted.forEach(function (e) {
      if (!byKind.has(e.kind)) { byKind.set(e.kind, []); kinds.push(e.kind); }
      byKind.get(e.kind).push(e);
    });
    kinds.sort(function (a, b) { return total(b) - total(a); });
    kinds.forEach(function (kind) {
      var list = byKind.get(kind);
      var summary = el("summary");
      summary.appendChild(el("code", kind));
      summary.appendChild(document.createTextNode(" (" + list.length + ")"));
      outLists.appendChild(listBlock(summary, list.map(function (e) {
        return [el("code", e.value), " \u2192 ", el("code", e.placeholder), " \u00d7" + e.count];
      }), 0, false));
    });
    if (d.redacted_omitted) {
      outLists.appendChild(el("p", "\u2026 and " + d.redacted_omitted + " more values not listed."));
    }
  }

  copyButton.addEventListener("click", function () {
    var text = outText.value;
    var done = function () { copyButton.textContent = "Copied"; };
    var fallback = function () {
      outText.focus();
      outText.select();
      try { if (document.execCommand("copy")) done(); } catch (e) { /* select-and-copy by hand */ }
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, fallback);
    } else {
      fallback();
    }
  });

  uploadButton.addEventListener("click", function () {
    if (!needText()) return;
    var file = new File([pasteText.value], "pasted.log", { type: "text/plain" });
    uploadButton.disabled = true;
    uploadOne(file, profileValue()).then(function () { uploadButton.disabled = false; });
  });
})();
