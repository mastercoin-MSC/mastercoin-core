(function () {
  var root = document.documentElement;
  var saved = null;
  try { saved = localStorage.getItem("mc-theme"); } catch (e) {}
  if (saved === "dark" || (!saved && window.matchMedia("(prefers-color-scheme: dark)").matches)) {
    root.setAttribute("data-theme", "dark");
  }
  document.addEventListener("DOMContentLoaded", function () {
    document.getElementById("btn-theme").addEventListener("click", function () {
      var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("mc-theme", next); } catch (e) {}
    });
  });
})();
