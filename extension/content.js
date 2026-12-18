(() => {
  if (window.__CLOAKVAULT_V031_ACTIVE__) return;
  window.__CLOAKVAULT_V031_ACTIVE__ = true;

  let autoProtect = true;
  let internalMutation = false;
  let dispatchingCleanPaste = false;

  const rawToToken = new Map();   // "category:raw" -> token
  const tokenToRaw = new Map();   // token -> raw
  const seqByCat = {};
  let customTerms = [];

  function saveState() {
    try {
      if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
        chrome.storage.local.set({
          cloak_autoProtect: autoProtect,
          cloak_rawToToken: Array.from(rawToToken.entries()),
          cloak_tokenToRaw: Array.from(tokenToRaw.entries()),
          cloak_seqByCat: seqByCat,
          cloak_customTerms: customTerms
        });
      }
    } catch (_e) {}
  }

  function loadState() {
    try {
      if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
        chrome.storage.local.get(
          ["cloak_autoProtect", "cloak_rawToToken", "cloak_tokenToRaw", "cloak_seqByCat", "cloak_customTerms"],
          (res) => {
            if (typeof res.cloak_autoProtect === "boolean") autoProtect = res.cloak_autoProtect;
            if (Array.isArray(res.cloak_rawToToken)) {
              res.cloak_rawToToken.forEach(([k, v]) => rawToToken.set(k, v));
            }
            if (Array.isArray(res.cloak_tokenToRaw)) {
              res.cloak_tokenToRaw.forEach(([k, v]) => tokenToRaw.set(k, v));
            }
            if (res.cloak_seqByCat && typeof res.cloak_seqByCat === "object") {
              Object.assign(seqByCat, res.cloak_seqByCat);
            }
            if (Array.isArray(res.cloak_customTerms)) {
              customTerms = res.cloak_customTerms;
            }
            updatePillAppearance();
            restoreAndHighlightPage();
          }
        );
      }
    } catch (_e) {}
  }

  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.onChanged) {
    chrome.storage.onChanged.addListener((changes) => {
      if (changes.cloak_autoProtect) {
        autoProtect = Boolean(changes.cloak_autoProtect.newValue);
        updatePillAppearance();
        restoreAndHighlightPage();
      }
      if (changes.cloak_customTerms && Array.isArray(changes.cloak_customTerms.newValue)) {
        customTerms = changes.cloak_customTerms.newValue;
      }
      if (changes.cloak_tokenToRaw && Array.isArray(changes.cloak_tokenToRaw.newValue)) {
        tokenToRaw.clear();
        changes.cloak_tokenToRaw.newValue.forEach(([k, v]) => tokenToRaw.set(k, v));
        updatePillAppearance();
        restoreAndHighlightPage();
      }
    });
  }

  // -------------------------------------------------------------------------
  // Soft Green Restored-Word Highlight Style (CSS Custom Highlight API)
  // -------------------------------------------------------------------------
  function ensureHighlightStyles() {
    if (!document.head && !document.documentElement) return;
    if (document.getElementById("cloakvault-highlight-style")) return;
    const st = document.createElement("style");
    st.id = "cloakvault-highlight-style";
    st.textContent = `
      ::highlight(cloakvault-restored) {
        background-color: rgba(16, 185, 129, 0.24);
        text-decoration: underline solid #10b981;
      }
    `;
    (document.head || document.documentElement).appendChild(st);
  }

  // -------------------------------------------------------------------------
  // Synchronous Sub-Millisecond Reversible Tokenizer
  // -------------------------------------------------------------------------
  function padNum(n, w) {
    return String(n).padStart(w, "0");
  }

  function luhnValid(s) {
    const d = s.replace(/\D/g, "");
    if (d.length < 13 || d.length > 19 || /^(\d)\1+$/.test(d)) return false;
    let sum = 0;
    for (let i = 0; i < d.length; i++) {
      let n = d.charCodeAt(d.length - 1 - i) - 48;
      if (i % 2 === 1) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
    }
    return sum % 10 === 0;
  }

  function isSynthetic(val) {
    const markers = [
      "CLOAK_", "sk-cloak-", "AKIA0000CLOAK", "@cloak.local",
      "0x0000000000000000000000000000000000", "Person_Cloak_", "000000000000CLOAKKEY"
    ];
    if (markers.some(m => val.includes(m))) return true;
    const digits = val.replace(/\D/g, "");
    return /^90000\d{4}$/.test(digits) || /^505000\d{4}$/.test(digits) || /^400000000000\d{4}$/.test(digits);
  }

  const RULES = [
    {
      category: "JWT_TOKEN",
      regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
      format: n => `eyJCLOAKTOKEN${padNum(n, 4)}.eyJpayload.sig`
    },
    {
      category: "API_KEY",
      regex: /\b(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{16,})\b/g,
      format: n => `sk-cloak-mock-${padNum(n, 4)}`
    },
    {
      category: "AWS_ACCESS_KEY",
      regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
      format: n => `AKIA0000CLOAK${padNum(n, 7)}`
    },
    {
      category: "EVM_PRIVATE_KEY",
      regex: /\b0x[a-fA-F0-9]{64}\b/g,
      format: n => `0x${"0".repeat(48)}0000CLOAKKEY${padNum(n, 4)}`
    },
    {
      category: "EVM_ADDRESS",
      regex: /\b0x[a-fA-F0-9]{40}\b/g,
      format: n => `0x0000000000000000000000000000000000${n.toString(16).padStart(6, "0")}`
    },
    {
      category: "PAYMENT_CARD",
      regex: /\b(?:\d[ -]*?){13,19}\b/g,
      validate: s => luhnValid(s),
      format: n => `4000-0000-0000-${padNum(n, 4)}`
    },
    {
      category: "US_SSN",
      regex: /\b(?!000|666|9\d\d)\d{3}[- ](?!00)\d{2}[- ](?!0000)\d{4}\b/g,
      format: n => `900-00-${padNum(n, 4)}`
    },
    {
      category: "EMAIL",
      regex: /\b[A-Za-z0-9._%+-]+@(?!cloak\.local\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
      format: n => `user_${padNum(n, 4)}@cloak.local`
    },
    {
      category: "US_PHONE",
      regex: /(?:\+1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b/g,
      format: n => `(505) 000-${padNum(n, 4)}`
    },
    {
      category: "NAMED_RECORD",
      regex: /(?:Patient|Client|Customer|Applicant|Beneficiary|Account Holder)[ \t]*:[ \t]*([A-Z][a-z]{1,20}(?:[ \t]+[A-Z][a-z]{1,20}){1,2})\b/g,
      captureGroup: 1,
      format: n => `Person_Cloak_${padNum(n, 4)}`
    }
  ];

  function escapeRe(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function issueToken(category, rawVal, formatter) {
    const key = `${category}:${rawVal}`;
    if (rawToToken.has(key)) return rawToToken.get(key);
    const next = (seqByCat[category] || 0) + 1;
    seqByCat[category] = next;
    const tok = formatter(next);
    rawToToken.set(key, tok);
    tokenToRaw.set(tok, rawVal);
    return tok;
  }

  function sanitizeTextSync(rawText) {
    if (!rawText || !autoProtect) return { sanitized: rawText, count: 0 };
    const candidates = [];
    let prio = 0;

    const sortedCustom = [...customTerms].sort((a, b) => b.term.length - a.term.length);
    for (const item of sortedCustom) {
      if (!item.term || isSynthetic(item.term)) continue;
      const re = new RegExp(escapeRe(item.term), "g");
      let m;
      while ((m = re.exec(rawText)) !== null) {
        candidates.push({
          start: m.index,
          end: m.index + m[0].length,
          prio,
          category: item.category || "CUSTOM",
          rawVal: m[0],
          format: n => `${item.category || "CUSTOM"}_CLOAK_${padNum(n, 4)}`
        });
      }
      prio++;
    }

    for (const rule of RULES) {
      rule.regex.lastIndex = 0;
      let m;
      while ((m = rule.regex.exec(rawText)) !== null) {
        let start = m.index;
        let rawVal = m[0];
        if (rule.captureGroup && m[rule.captureGroup]) {
          const sub = m[rule.captureGroup];
          start = m.index + m[0].lastIndexOf(sub);
          rawVal = sub;
        }
        const end = start + rawVal.length;
        if (isSynthetic(rawVal)) continue;
        if (rule.validate && !rule.validate(rawVal)) continue;
        candidates.push({ start, end, prio, category: rule.category, rawVal, format: rule.format });
      }
      prio++;
    }

    if (candidates.length === 0) return { sanitized: rawText, count: 0 };

    candidates.sort((a, b) => (a.start - b.start) || ((b.end - b.start) - (a.end - a.start)) || (a.prio - b.prio));

    const accepted = [];
    let cursor = 0;
    for (const c of candidates) {
      if (c.start < cursor) continue;
      const token = issueToken(c.category, c.rawVal, c.format);
      accepted.push({ start: c.start, end: c.end, token });
      cursor = c.end;
    }

    let out = "";
    let last = 0;
    for (const a of accepted) {
      out += rawText.slice(last, a.start) + a.token;
      last = a.end;
    }
    out += rawText.slice(last);

    saveState();
    updatePillAppearance();

    try {
      if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
        chrome.runtime.sendMessage({ type: "CLOAK_SYNC_SANITIZE", text: rawText }, () => {
          void chrome.runtime.lastError;
        });
      }
    } catch (_e) {}

    return { sanitized: out, count: accepted.length };
  }

  function rehydrateStringSync(str) {
    if (!str || tokenToRaw.size === 0) return { restored: str, swaps: 0 };
    if (
      !str.includes("Cloak_") &&
      !str.includes("_CLOAK_") &&
      !str.includes("@cloak.local") &&
      !str.includes("sk-cloak-") &&
      !str.includes("AKIA0000CLOAK") &&
      !str.includes("900-00-") &&
      !str.includes("(505) 000-") &&
      !str.includes("4000-0000-0000-") &&
      !str.includes("0x000000000000")
    ) {
      return { restored: str, swaps: 0 };
    }
    const tokens = Array.from(tokenToRaw.keys()).sort((a, b) => b.length - a.length);
    let restored = str;
    let swaps = 0;
    for (const tok of tokens) {
      if (restored.includes(tok)) {
        const parts = restored.split(tok);
        swaps += parts.length - 1;
        restored = parts.join(tokenToRaw.get(tok));
      }
    }
    return { restored, swaps };
  }

  // -------------------------------------------------------------------------
  // Rich-Text Editor Helpers (Preserving Multi-Line Paragraphs!)
  // -------------------------------------------------------------------------
  function findActiveComposer() {
    const active = document.activeElement;
    if (active && (active.tagName === "TEXTAREA" || active.isContentEditable)) {
      return active.closest?.("[contenteditable='true']") || active;
    }
    return (
      document.querySelector(".ql-editor[contenteditable='true']") ||
      document.querySelector("#prompt-textarea") ||
      document.querySelector("div[contenteditable='true']") ||
      document.querySelector("textarea")
    );
  }

  function readEditorText(el) {
    if (!el) return "";
    if (el.tagName === "TEXTAREA" || el.tagName === "INPUT") return el.value || "";
    return el.innerText || el.textContent || "";
  }

  function insertMultilineIntoContentEditable(host, cleanText) {
    const lines = cleanText.split("\n");
    lines.forEach((line, idx) => {
      if (idx > 0) {
        if (!document.execCommand("insertParagraph")) {
          document.execCommand("insertLineBreak");
        }
      }
      if (line.length > 0) {
        document.execCommand("insertText", false, line);
      }
    });
  }

  function replaceEntireEditorText(el, nextText) {
    if (!el) return;
    const normalized = nextText.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    internalMutation = true;
    try {
      el.focus();
      if (el.tagName === "TEXTAREA" || el.tagName === "INPUT") {
        const setter = Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, "value")?.set;
        if (setter) setter.call(el, normalized);
        else el.value = normalized;
        el.dispatchEvent(new Event("input", { bubbles: true }));
        return;
      }

      const sel = window.getSelection();
      if (sel) {
        const range = document.createRange();
        range.selectNodeContents(el);
        sel.removeAllRanges();
        sel.addRange(range);
      }
      document.execCommand("delete");
      insertMultilineIntoContentEditable(el, normalized);
    } finally {
      internalMutation = false;
    }
  }

  function scrubComposerNow() {
    if (!autoProtect || internalMutation) return 0;
    const el = findActiveComposer();
    if (!el) return 0;
    const raw = readEditorText(el);
    if (!raw || !raw.trim()) return 0;
    const res = sanitizeTextSync(raw);
    if (res.count > 0 && res.sanitized !== raw) {
      replaceEntireEditorText(el, res.sanitized);
      flashPillStatus(`Protected ${res.count} private detail${res.count === 1 ? "" : "s"}!`);
      return res.count;
    }
    return 0;
  }

  // -------------------------------------------------------------------------
  // 1. Multi-Line Aware Instant Paste Shield
  // -------------------------------------------------------------------------
  window.addEventListener(
    "paste",
    (e) => {
      if (!autoProtect || dispatchingCleanPaste) return;
      let rawTarget = e.target;
      if (rawTarget && rawTarget.nodeType === 3) rawTarget = rawTarget.parentElement;
      const host =
        rawTarget?.tagName === "TEXTAREA" || rawTarget?.tagName === "INPUT"
          ? rawTarget
          : rawTarget?.closest?.("[contenteditable='true']");
      if (!host) return;

      const clipText = e.clipboardData?.getData("text/plain");
      if (!clipText) return;

      const normalizedClip = clipText.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
      const res = sanitizeTextSync(normalizedClip);
      if (res.count > 0 && res.sanitized !== normalizedClip) {
        e.preventDefault();
        e.stopImmediatePropagation();

        if (host.tagName === "TEXTAREA" || host.tagName === "INPUT") {
          const start = host.selectionStart ?? host.value.length;
          const end = host.selectionEnd ?? host.value.length;
          const updated = host.value.slice(0, start) + res.sanitized + host.value.slice(end);
          replaceEntireEditorText(host, updated);
        } else {
          // Dispatch clean ClipboardEvent so Quill/ProseMirror build native multi-line <p> blocks
          const beforeText = readEditorText(host);
          let frameworkHandled = false;
          try {
            if (typeof DataTransfer !== "undefined" && typeof ClipboardEvent !== "undefined") {
              const dt = new DataTransfer();
              dt.setData("text/plain", res.sanitized);
              const cleanPaste = new ClipboardEvent("paste", {
                bubbles: true,
                cancelable: true,
                composed: true,
                clipboardData: dt
              });
              dispatchingCleanPaste = true;
              const notCancelled = (rawTarget || host).dispatchEvent(cleanPaste);
              dispatchingCleanPaste = false;
              if (!notCancelled && readEditorText(host) !== beforeText) {
                frameworkHandled = true;
              }
            }
          } catch (_err) {
            dispatchingCleanPaste = false;
          }

          if (!frameworkHandled) {
            insertMultilineIntoContentEditable(host, res.sanitized);
          }
        }
        flashPillStatus(`Hid ${res.count} private detail${res.count === 1 ? "" : "s"} on paste!`);
      }
    },
    true
  );

  // -------------------------------------------------------------------------
  // 2. Synchronous Enter & Send-Button Interception
  // -------------------------------------------------------------------------
  window.addEventListener(
    "keydown",
    (e) => {
      if (!autoProtect) return;
      if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
        scrubComposerNow();
      }
    },
    true
  );

  function isLikelySendButton(target) {
    if (!target || !target.closest) return false;
    const btn = target.closest("button, [role='button']");
    if (!btn || btn.id === "cloakvault-simple-pill") return false;
    const label = (
      (btn.getAttribute("aria-label") || "") + " " +
      (btn.getAttribute("mattooltip") || "") + " " +
      (btn.getAttribute("data-testid") || "") + " " +
      (btn.className || "") + " " +
      (btn.textContent || "")
    ).toLowerCase();
    return label.includes("send") || label.includes("submit") || btn.getAttribute("type") === "submit";
  }

  window.addEventListener("pointerdown", (e) => {
    if (autoProtect && isLikelySendButton(e.target)) scrubComposerNow();
  }, true);

  window.addEventListener("click", (e) => {
    if (autoProtect && isLikelySendButton(e.target)) scrubComposerNow();
  }, true);

  // -------------------------------------------------------------------------
  // 3. Restore Tokens & Paint Soft Green Highlights (CSS.highlights)
  // -------------------------------------------------------------------------
  function isExcludedFromRehydrate(node) {
    const el = node.parentElement;
    if (!el) return true;
    if (
      el.closest("[contenteditable='true']") ||
      el.closest("textarea, input, script, style, noscript") ||
      el.closest("#cloakvault-simple-pill") ||
      el.closest("nav, side-nav, mat-sidenav")
    ) {
      return true;
    }
    return false;
  }

  function restoreAndHighlightPage() {
    if (!document.body) return;
    ensureHighlightStyles();

    const supportsHighlightApi =
      typeof CSS !== "undefined" &&
      CSS.highlights &&
      typeof Highlight !== "undefined" &&
      typeof document.createRange === "function";

    if (!autoProtect || tokenToRaw.size === 0) {
      if (supportsHighlightApi) CSS.highlights.delete("cloakvault-restored");
      return;
    }

    const secretValues = Array.from(new Set(tokenToRaw.values()))
      .filter(v => v && v.length >= 3)
      .sort((a, b) => b.length - a.length);

    const highlightRanges = [];
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    let textNode;

    while ((textNode = walker.nextNode())) {
      if (isExcludedFromRehydrate(textNode)) continue;
      let val = textNode.nodeValue;
      if (!val || val.length < 3) continue;

      // Step A: Swap any synthetic mock tokens back to real local secrets
      if (val.length >= 8) {
        const res = rehydrateStringSync(val);
        if (res.swaps > 0 && res.restored !== val) {
          val = res.restored;
          textNode.nodeValue = val;
        }
      }

      // Step B: Highlight every restored secret in soft emerald green
      if (supportsHighlightApi && highlightRanges.length < 400) {
        for (const secret of secretValues) {
          let searchFrom = 0;
          while (searchFrom < val.length) {
            const hit = val.indexOf(secret, searchFrom);
            if (hit === -1) break;
            const rng = document.createRange();
            rng.setStart(textNode, hit);
            rng.setEnd(textNode, hit + secret.length);
            highlightRanges.push(rng);
            searchFrom = hit + secret.length;
            if (highlightRanges.length >= 400) break;
          }
        }
      }
    }

    if (supportsHighlightApi) {
      if (highlightRanges.length > 0) {
        CSS.highlights.set("cloakvault-restored", new Highlight(...highlightRanges));
      } else {
        CSS.highlights.delete("cloakvault-restored");
      }
    }
  }

  // -------------------------------------------------------------------------
  // 4. Floating Status Pill
  // -------------------------------------------------------------------------
  let pillBtn = null;
  let pillDot = null;
  let pillLabel = null;
  let flashTimer = null;

  function defaultPillText() {
    if (!autoProtect) return "Safe Mode: Paused";
    const count = tokenToRaw.size;
    return count > 0 ? `Safe Mode: ON (${count} protected)` : "Safe Mode: ON";
  }

  function updatePillAppearance() {
    if (!pillBtn || !pillDot || !pillLabel) return;
    if (autoProtect) {
      pillDot.style.background = "#10b981";
      pillBtn.style.color = "#065f46";
      pillBtn.style.borderColor = "#6ee7b7";
      pillBtn.style.background = "#ffffff";
      pillLabel.textContent = defaultPillText();
    } else {
      pillDot.style.background = "#f59e0b";
      pillBtn.style.color = "#92400e";
      pillBtn.style.borderColor = "#fcd34d";
      pillBtn.style.background = "#fffbeb";
      pillLabel.textContent = "Safe Mode: Paused";
    }
  }

  function flashPillStatus(msg) {
    if (!pillLabel || !pillBtn) return;
    if (flashTimer) clearTimeout(flashTimer);
    pillLabel.textContent = msg;
    pillBtn.style.background = "#dcfce7";
    flashTimer = setTimeout(() => {
      updatePillAppearance();
    }, 2800);
  }

  function mountPill() {
    if (!document.body || document.getElementById("cloakvault-simple-pill")) return;
    pillBtn = document.createElement("button");
    pillBtn.id = "cloakvault-simple-pill";
    pillBtn.type = "button";
    pillBtn.title = "Green underlined words on this page were hidden from the AI and restored only on your screen.";
    Object.assign(pillBtn.style, {
      position: "fixed",
      bottom: "18px",
      right: "18px",
      zIndex: "2147483647",
      display: "flex",
      alignItems: "center",
      gap: "8px",
      padding: "8px 14px",
      borderRadius: "999px",
      background: "#ffffff",
      color: "#065f46",
      border: "1.5px solid #6ee7b7",
      boxShadow: "0 6px 20px rgba(15, 23, 42, 0.14)",
      fontFamily: "system-ui, -apple-system, sans-serif",
      fontSize: "13px",
      fontWeight: "600",
      cursor: "pointer"
    });

    pillDot = document.createElement("span");
    Object.assign(pillDot.style, {
      width: "9px",
      height: "9px",
      borderRadius: "999px",
      background: "#10b981"
    });

    pillLabel = document.createElement("span");
    pillLabel.textContent = defaultPillText();

    pillBtn.addEventListener("click", () => {
      autoProtect = !autoProtect;
      saveState();
      updatePillAppearance();
      if (autoProtect) scrubComposerNow();
      restoreAndHighlightPage();
    });

    pillBtn.append(pillDot, pillLabel);
    document.body.appendChild(pillBtn);
    updatePillAppearance();
  }

  loadState();

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => {
      mountPill();
      restoreAndHighlightPage();
    });
  } else {
    mountPill();
    restoreAndHighlightPage();
  }

  setInterval(() => {
    mountPill();
    restoreAndHighlightPage();
  }, 750);
})();
