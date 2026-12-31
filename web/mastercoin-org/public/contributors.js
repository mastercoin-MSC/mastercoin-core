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
  if (media.addEventListener) media.addEventListener("change", function () {
    applyTheme(root.getAttribute("data-theme"));
  });
  window.addEventListener("storage", function (e) {
    if (e.key === KEY || e.key === null) applyTheme(e.newValue || "auto");
  });

  var bar = document.getElementById("topbar");
  function setNavHeight() {
    root.style.setProperty("--nav-h", bar.getBoundingClientRect().height + "px");
  }
  setNavHeight();
  if ("ResizeObserver" in window) new ResizeObserver(setNavHeight).observe(bar);
  else window.addEventListener("resize", setNavHeight);

  var links = Array.prototype.slice.call(document.querySelectorAll('nav a[href^="#"]'));
  var sections = links.map(function (link) {
    return document.getElementById(link.getAttribute("href").slice(1));
  });
  var ticking = false;
  function updateNav() {
    ticking = false;
    var current = -1;
    var offset = bar.getBoundingClientRect().height + 32;
    sections.forEach(function (sec, i) {
      if (sec && sec.getBoundingClientRect().top <= offset) current = i;
    });
    if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2 && window.scrollY > 0) {
      current = sections.length - 1;
    }
    links.forEach(function (link, i) {
      if (i === current) link.setAttribute("aria-current", "location");
      else link.removeAttribute("aria-current");
    });
  }
  window.addEventListener("scroll", function () {
    if (!ticking) { ticking = true; window.requestAnimationFrame(updateNav); }
  }, { passive: true });
  window.addEventListener("hashchange", updateNav);
  updateNav();

})();
