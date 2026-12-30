(function () {
  "use strict";
  var root = document.documentElement;
  var KEY = "mastercoin-org-theme";
  var media = window.matchMedia("(prefers-color-scheme: dark)");

  function applyTheme(pref) {
    if (pref !== "light" && pref !== "dark") pref = "auto";
    root.setAttribute("data-theme", pref);
    document.querySelectorAll("[data-theme-choice]").forEach(function (button) {
      button.setAttribute("aria-pressed", String(button.getAttribute("data-theme-choice") === pref));
    });
    var dark = pref === "dark" || (pref === "auto" && media.matches);
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", dark ? "#0d121a" : "#ffffff");
  }

  applyTheme(root.getAttribute("data-theme"));
  document.querySelectorAll("[data-theme-choice]").forEach(function (button) {
    button.addEventListener("click", function () {
      var pref = button.getAttribute("data-theme-choice");
      applyTheme(pref);
      try { window.localStorage.setItem(KEY, pref); } catch (e) {}
    });
  });

  if (media.addEventListener) {
    media.addEventListener("change", function () {
      applyTheme(root.getAttribute("data-theme"));
    });
  }
  window.addEventListener("storage", function (e) {
    if (e.key === KEY || e.key === null) applyTheme(e.newValue || "auto");
  });

  var bar = document.getElementById("topbar");
  if (bar) {
    var setNavHeight = function () {
      root.style.setProperty("--nav-h", bar.getBoundingClientRect().height + "px");
    };
    setNavHeight();
    if ("ResizeObserver" in window) new ResizeObserver(setNavHeight).observe(bar);
    else window.addEventListener("resize", setNavHeight);
  }
})();
