const toggleBtn = document.getElementById("toggle-btn");
const countEl = document.getElementById("vault-count");
const form = document.getElementById("custom-form");
const inp = document.getElementById("custom-input");
const chipList = document.getElementById("chip-list");
const clearBtn = document.getElementById("clear-btn");

function render() {
  chrome.storage.local.get(["cloak_autoProtect", "cloak_tokenToRaw", "cloak_customTerms"], (res) => {
    const on = res.cloak_autoProtect !== false;
    toggleBtn.textContent = on ? "Safe Mode: ON" : "Paused";
    toggleBtn.style.background = on ? "#dcfce7" : "#fef3c7";
    toggleBtn.style.color = on ? "#15803d" : "#92400e";

    const count = Array.isArray(res.cloak_tokenToRaw) ? res.cloak_tokenToRaw.length : 0;
    countEl.textContent = `${count} item${count === 1 ? "" : "s"}`;

    const terms = Array.isArray(res.cloak_customTerms) ? res.cloak_customTerms : [];
    chipList.replaceChildren();
    for (const t of terms) {
      if (!t || !t.term) continue;
      const chip = document.createElement("span");
      chip.className = "chip";
      chip.textContent = String(t.term);
      chipList.appendChild(chip);
    }
  });
}

toggleBtn.addEventListener("click", () => {
  chrome.storage.local.get(["cloak_autoProtect"], (res) => {
    const next = !(res.cloak_autoProtect !== false);
    chrome.storage.local.set({ cloak_autoProtect: next }, render);
  });
});

form.addEventListener("submit", (e) => {
  e.preventDefault();
  const term = inp.value.trim();
  if (!term) return;
  chrome.storage.local.get(["cloak_customTerms"], (res) => {
    const terms = Array.isArray(res.cloak_customTerms) ? res.cloak_customTerms : [];
    if (!terms.some(t => t.term === term)) {
      terms.push({ term, category: "PERSON" });
    }
    inp.value = "";
    chrome.storage.local.set({ cloak_customTerms: terms }, render);
  });
});

clearBtn.addEventListener("click", () => {
  chrome.storage.local.set({
    cloak_rawToToken: [],
    cloak_tokenToRaw: [],
    cloak_seqByCat: {},
    cloak_customTerms: []
  }, render);
});

render();
