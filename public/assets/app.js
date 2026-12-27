(() => {
  const getMeta = () => document.querySelector('meta[name="color-scheme"]');
  const sysDark = () => window.matchMedia("(prefers-color-scheme: dark)").matches;

  const currentRenderedScheme = () => {
    const content = getMeta()?.content || "light dark";
    if (content === "dark" || content === "light") return content;
    return sysDark() ? "dark" : "light";
  };

  window.addEventListener("storage", (e) => {
    if (e.key === "color-scheme" && getMeta()) {
      getMeta().content = e.newValue ?? "light dark";
    }
  });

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
        <nav class="nav-links" aria-label="Primary">
          ${links
            .map(
              ([href, label, key]) =>
                `<a href="${href}"${active === key ? ' aria-current="page"' : ""}>${label}</a>`,
            )
            .join("")}
          <a href="https://github.com/andclient" target="_blank" rel="noreferrer">GitHub</a>
          <button class="btn btn-sm" id="theme-toggle" type="button" title="Toggle color scheme">Theme</button>
        </nav>
      </div>`;
    const btn = document.getElementById("theme-toggle");
    if (btn) {
      btn.addEventListener("click", () => {
        const target = currentRenderedScheme() === "dark" ? "light" : "dark";
        const system = sysDark() ? "dark" : "light";
        try {
          if (target === system) {
            localStorage.removeItem("color-scheme");
          } else {
            localStorage.setItem("color-scheme", target);
          }
        } catch {}
        if (getMeta()) {
          getMeta().content = target === system ? "light dark" : target;
        }
      });
    }
  };

  window.acRenderFooter = () => {
    const el = document.getElementById("site-footer");
    if (!el) return;
    el.innerHTML = `
      <div class="footer-inner">
        <span>andclient — extensible native workbench under 200 MB RAM.</span>
        <span>
          <a href="/api/v1/openapi.json">OpenAPI</a> ·
          <a href="/api/v1/marketplace/registry.json">Registry JSON</a> ·
          <a href="/release-manifest.json">Release Manifest</a> ·
          <a href="https://github.com/andclient/marketplace">Submit Extension PR</a>
        </span>
      </div>`;
  };
})();
