(() => {
  const THEME_KEY = "oriole_console_theme";

  function currentTheme() {
    return document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
  }

  function applyTheme(theme) {
    const t = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", t);
    document.documentElement.style.colorScheme = t;
    try {
      localStorage.setItem(THEME_KEY, t);
    } catch (_) {}
    document.querySelectorAll("#themeToggle").forEach((btn) => {
      btn.title = t === "light" ? "切换到深色" : "切换到浅色";
      btn.setAttribute("aria-label", btn.title);
    });
  }

  function toggleTheme() {
    applyTheme(currentTheme() === "light" ? "dark" : "light");
  }

  function initThemeFromStorage() {
    let t = null;
    try {
      t = localStorage.getItem(THEME_KEY);
    } catch (_) {}
    if (t !== "light" && t !== "dark") {
      t = window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
    }
    applyTheme(t);
    try {
      window.matchMedia("(prefers-color-scheme: light)").addEventListener("change", (e) => {
        let stored = null;
        try {
          stored = localStorage.getItem(THEME_KEY);
        } catch (_) {}
        if (stored === "light" || stored === "dark") return;
        applyTheme(e.matches ? "light" : "dark");
      });
    } catch (_) {}
  }

  function esc(s) {
    return String(s ?? "").replace(/[&<>"']/g, (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])
    );
  }

  function openDialog(el) {
    if (!el) return;
    if (!el.hasAttribute("closedby")) el.setAttribute("closedby", "any");
    if (!el.open) el.showModal();
  }

  function closeDialog(el) {
    if (el && el.open) el.close();
  }

  window.OrioleShared = {
    THEME_KEY,
    currentTheme,
    applyTheme,
    toggleTheme,
    initThemeFromStorage,
    esc,
    openDialog,
    closeDialog,
  };

  window.toggleTheme = toggleTheme;
  initThemeFromStorage();
})();
