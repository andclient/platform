(() => {
  const saved = localStorage.getItem("ac_theme");
  if (saved) document.documentElement.setAttribute("data-theme", saved);

  window.acEscape = (v) =>
    String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");

  window.acRenderNav = (active) => {
    const el = document.getElementById("site-nav");
    if (!el) return;
    const links = [
      ["/", "Overview", "home"],
      ["/marketplace", "Marketplace", "marketplace"],
      ["/downloads", "Downloads", "downloads"],
      ["/docs", "Docs", "docs"],
      ["/crashes", "Crashes", "crashes"],
      ["/admin", "Admin", "admin"],
    ];
    el.innerHTML = `
      <div class="nav-inner">
        <a class="brand" href="/">
          <span class="brand-mark">ac</span>
          <span>andclient</span>
        </a>
        <div class="nav-links">
          ${links
            .map(
              ([href, label, key]) =>
                `<a href="${href}" class="${active === key ? "active" : ""}">${label}</a>`,
            )
            .join("")}
          <a href="https://github.com/andclient" target="_blank" rel="noreferrer">GitHub</a>
          <button class="btn btn-sm" id="theme-toggle" type="button" title="Toggle theme">Theme</button>
        </div>
      </div>`;
    const btn = document.getElementById("theme-toggle");
    if (btn) {
      btn.addEventListener("click", () => {
        const cur = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
        document.documentElement.setAttribute("data-theme", cur);
        localStorage.setItem("ac_theme", cur);
      });
    }
  };

  window.acRenderFooter = () => {
    const el = document.getElementById("site-footer");
    if (!el) return;
    el.innerHTML = `
      <div class="footer-inner">
        <span>andclient — modular native workbench under 200 MB RAM.</span>
        <span>
          <a href="/api/v1/openapi.json">OpenAPI</a> ·
          <a href="/api/v1/marketplace/registry.json">Registry JSON</a> ·
          <a href="https://github.com/andclient/marketplace">Submit Extension PR</a>
        </span>
      </div>`;
  };
})();
