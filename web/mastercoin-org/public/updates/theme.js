(function () {
  var root = document.documentElement;
  var saved = null;
  try { saved = localStorage.getItem("mc-theme"); } catch (e) {}
  if (saved === "dark" || (!saved && window.matchMedia("(prefers-color-scheme: dark)").matches)) {
    root.setAttribute("data-theme", "dark");
  }
  document.addEventListener("DOMContentLoaded", function () {
    var btnTheme = document.getElementById("btn-theme");
    if (btnTheme) {
      btnTheme.addEventListener("click", function () {
        var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
        root.setAttribute("data-theme", next);
        try { localStorage.setItem("mc-theme", next); } catch (e) {}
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
        if (y <= 60) {
          navWrap.classList.remove("is-hidden");
          topBtn.classList.remove("is-visible");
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
