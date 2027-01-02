(function () {
  var pref = "auto";
  try {
    var saved = window.localStorage.getItem("mastercoin-org-theme");
    if (saved !== "light" && saved !== "dark" && saved !== "auto") {
      saved = window.localStorage.getItem("mc-theme");
    }
    if (saved === "light" || saved === "dark" || saved === "auto") pref = saved;
  } catch (e) {}
  document.documentElement.setAttribute("data-theme", pref);
  document.documentElement.classList.add("js");
})();
