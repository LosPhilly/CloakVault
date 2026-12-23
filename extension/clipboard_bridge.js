(() => {
  if (window.__CLOAKVAULT_CLIP_BRIDGE_V133__) return;
  window.__CLOAKVAULT_CLIP_BRIDGE_V133__ = true;

  const TOKEN_MARKER_RE = /(?:Cloak_|_CLOAK_|-CLOAK-|CLOAK|@cloak\.local|\.cloak\.local|sk-cloak-|cloak_secret_|bc1qcloak|900-00-\d{4}|99-000\d{4}|\(505\) 000-\d{4}|\+1-505-000-\d{4}|4000-0000-0000-\d{4}|0x000000000000)/;

  function requestSyncRehydrate(rawStr) {
    if (typeof rawStr !== "string" || rawStr.length < 8 || !TOKEN_MARKER_RE.test(rawStr)) {
      return rawStr;
    }
    const root = document.documentElement;
    if (!root) return rawStr;
    try {
      root.setAttribute("data-cv-clip-in", rawStr);
      document.dispatchEvent(new CustomEvent("cloakvault:rehydrate-clip"));
      const out = root.getAttribute("data-cv-clip-out");
      return typeof out === "string" && out.length > 0 ? out : rawStr;
    } catch (_e) {
      return rawStr;
    } finally {
      try {
        root.removeAttribute("data-cv-clip-in");
        root.removeAttribute("data-cv-clip-out");
      } catch (_e2) {}
    }
  }

  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      const origWriteText = navigator.clipboard.writeText;
      Object.defineProperty(navigator.clipboard, "writeText", {
        configurable: true,
        writable: true,
        value: function (text) {
          const restored = requestSyncRehydrate(typeof text === "string" ? text : String(text ?? ""));
          return origWriteText.call(this, restored);
        }
      });
    }

    if (navigator.clipboard && typeof navigator.clipboard.write === "function" && typeof ClipboardItem !== "undefined") {
      const origWrite = navigator.clipboard.write;
      Object.defineProperty(navigator.clipboard, "write", {
        configurable: true,
        writable: true,
        value: async function (items) {
          try {
            if (!Array.isArray(items)) return origWrite.call(this, items);
            const patchedItems = await Promise.all(
              items.map(async (item) => {
                if (!item || !Array.isArray(item.types)) return item;
                const hasPlain = item.types.includes("text/plain");
                const hasHtml = item.types.includes("text/html");
                if (!hasPlain && !hasHtml) return item;
                const nextMap = {};
                let changed = false;
                for (const mime of item.types) {
                  const blob = await item.getType(mime);
                  if (mime === "text/plain" || mime === "text/html") {
                    const txt = await blob.text();
                    const rest = requestSyncRehydrate(txt);
                    if (rest !== txt) changed = true;
                    nextMap[mime] = new Blob([rest], { type: mime });
                  } else {
                    nextMap[mime] = blob;
                  }
                }
                return changed ? new ClipboardItem(nextMap) : item;
              })
            );
            return origWrite.call(this, patchedItems);
          } catch (_err) {
            return origWrite.call(this, items);
          }
        }
      });
    }
  } catch (_e) {}
})();
