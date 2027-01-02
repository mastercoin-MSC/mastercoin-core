(function () {
  var root = document.documentElement;
  var media = window.matchMedia("(prefers-color-scheme: dark)");

  function readPref() {
    var saved = null;
    try {
      saved = localStorage.getItem("mastercoin-org-theme") || localStorage.getItem("mc-theme");
    } catch (e) {}
    if (saved === "light" || saved === "dark" || saved === "auto") return saved;
    return "auto";
  }

  function isDark(pref) {
    var p = pref || root.getAttribute("data-theme") || readPref();
    if (p === "dark") return true;
    if (p === "light") return false;
    return media.matches;
  }

  function giscusTheme() {
    var dark = isDark();
    if (location.protocol === "https:" && location.hostname === "mastercoin.org") {
      return dark
        ? "https://mastercoin.org/updates/giscus-dark.css?v=20270102c"
        : "https://mastercoin.org/updates/giscus-light.css?v=20270102c";
    }
    return dark ? "transparent_dark" : "noborder_light";
  }

  function updateMeta() {
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", isDark() ? "#070c12" : "#f4f7fa");
  }

  function syncGiscusTheme() {
    var theme = giscusTheme();
    var script = document.querySelector('script[src="https://giscus.app/client.js"]');
    if (script && script.getAttribute("data-theme") !== theme) {
      script.setAttribute("data-theme", theme);
    }
    var frame = document.querySelector("iframe.giscus-frame");
    if (frame && frame.contentWindow) {
      try {
        frame.contentWindow.postMessage(
          { giscus: { setConfig: { theme: theme } } },
          "https://giscus.app"
        );
      } catch (e) {}
    }
  }

  var initialPref = readPref();
  root.setAttribute("data-theme", initialPref);
  updateMeta();

  document.addEventListener("DOMContentLoaded", function () {
    syncGiscusTheme();
    updateMeta();

    var btnTheme = document.getElementById("btn-theme");
    if (btnTheme) {
      btnTheme.addEventListener("click", function () {
        var next = isDark() ? "light" : "dark";
        root.setAttribute("data-theme", next);
        try {
          localStorage.setItem("mastercoin-org-theme", next);
          localStorage.setItem("mc-theme", next);
        } catch (e) {}
        updateMeta();
        syncGiscusTheme();
      });
    }

    if (media.addEventListener) {
      media.addEventListener("change", function () {
        updateMeta();
        if (root.getAttribute("data-theme") === "auto") {
          syncGiscusTheme();
        }
      });
    }

    // Re-sync Giscus as soon as its iframe loads or posts its ready metadata
    window.addEventListener("message", function (ev) {
      if (ev.origin !== "https://giscus.app") return;
      if (ev.data && typeof ev.data === "object" && ev.data.giscus) {
        syncGiscusTheme();
      }
    });

    var commentsEl = document.querySelector(".comments");
    if (commentsEl && "MutationObserver" in window) {
      var obs = new MutationObserver(function () {
        var frame = commentsEl.querySelector("iframe.giscus-frame");
        if (frame) {
          frame.addEventListener("load", syncGiscusTheme);
          syncGiscusTheme();
          obs.disconnect();
        }
      });
      obs.observe(commentsEl, { childList: true, subtree: true });
    }

    var menuBtn = document.getElementById("btn-menu");
    var drawer = document.getElementById("mobile-drawer");
    if (menuBtn && drawer) {
      menuBtn.addEventListener("click", function () {
        var open = drawer.classList.toggle("open");
        menuBtn.setAttribute("aria-expanded", String(open));
      });
      drawer.querySelectorAll("a").forEach(function (link) {
        link.addEventListener("click", function () {
          drawer.classList.remove("open");
          menuBtn.setAttribute("aria-expanded", "false");
        });
      });
      document.addEventListener("keydown", function (ev) {
        if (ev.key === "Escape" && drawer.classList.contains("open")) {
          drawer.classList.remove("open");
          menuBtn.setAttribute("aria-expanded", "false");
          menuBtn.focus();
        }
      });
    }

    var navWrap = document.querySelector(".nav-wrap");
    if (!navWrap) return;

    var topBtn = document.createElement("button");
    topBtn.type = "button";
    topBtn.className = "back-to-top";
    topBtn.setAttribute("aria-label", "Back to top");
    topBtn.textContent = "↑ Top";
    topBtn.addEventListener("click", function () {
      window.scrollTo({ top: 0, behavior: "smooth" });
    });
    document.body.appendChild(topBtn);

    var lastY = window.scrollY || 0;
    var ticking = false;
    window.addEventListener("scroll", function () {
      if (ticking) return;
      ticking = true;
      window.requestAnimationFrame(function () {
        var y = window.scrollY || 0;
        var delta = y - lastY;
        var drawerOpen = drawer && drawer.classList.contains("open");
        if (y <= 60 || drawerOpen) {
          navWrap.classList.remove("is-hidden");
          if (y <= 60) topBtn.classList.remove("is-visible");
        } else if (delta > 8 && y > 120) {
          navWrap.classList.add("is-hidden");
          topBtn.classList.remove("is-visible");
        } else if (delta < -8) {
          navWrap.classList.remove("is-hidden");
          topBtn.classList.add("is-visible");
        }
        lastY = y;
        ticking = false;
      });
    }, { passive: true });
  });
})();
