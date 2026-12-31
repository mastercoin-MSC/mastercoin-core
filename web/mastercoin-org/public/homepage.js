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

  var copyStatus = document.getElementById("copy-status");
  function fallbackCopy(value) {
    var previous = document.activeElement;
    var area = document.createElement("textarea");
    area.value = value;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch (e) {}
    document.body.removeChild(area);
    if (previous && previous.focus) previous.focus({ preventScroll: true });
    if (!ok) throw new Error("copy failed");
  }
  document.querySelectorAll("[data-copy]").forEach(function (button) {
    var timer;
    button.addEventListener("click", async function () {
      var value = button.getAttribute("data-copy");
      var label = button.querySelector("span");
      var ok = true;
      try {
        if (navigator.clipboard && window.isSecureContext) {
          try { await navigator.clipboard.writeText(value); }
          catch (e) { fallbackCopy(value); }
        } else fallbackCopy(value);
      } catch (e) { ok = false; }
      clearTimeout(timer);
      label.textContent = ok ? "Copied" : "Failed";
      button.classList.toggle("done", ok);
      copyStatus.textContent = ok ? "Copied " + value : "Could not copy " + value;
      timer = setTimeout(function () {
        label.textContent = "Copy";
        button.classList.remove("done");
      }, 1600);
    });
  });

  var form = document.getElementById("lookup-form");
  var input = document.getElementById("lookup-input");
  var kind = document.getElementById("lookup-kind");
  var result = document.getElementById("lookup-result");
  var submit = document.getElementById("lookup-submit");
  var pending = null;

  function parse(raw) {
    var v = raw.trim();
    if (!v) return { error: "Enter a signet transaction ID, block height or address." };
    if (/^[0-9a-fA-F]{64}$/.test(v)) {
      return { kind: "TXID", url: "https://signet.mastercoin.org/#/tx/" + v.toLowerCase() };
    }
    var b = v.replace(/^(?:block\s*|#)/i, "");
    if (/^(?:\d+|\d{1,3}(?:,\d{3})+)$/.test(b)) {
      var n = Number(b.replace(/,/g, ""));
      if (!Number.isSafeInteger(n) || n > 999999999) return { error: "Enter a valid signet block height." };
      return { kind: "Block", block: String(n) };
    }
    if (v.length <= 2110 && /^(?:smsc1|tmsc1|rmsc1|smscpool1|tmscpool1|rmscpool1)[02-9ac-hj-np-z]+$/i.test(v)) {
      return { kind: "Address", url: "https://signet.mastercoin.org/#/address/" + encodeURIComponent(v) };
    }
    if (/^(?:bc1|msc1|mscpool1)/i.test(v) || (/^[13][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(v))) {
      return { error: "This is a mainnet address. Enter a signet address, such as one starting with tb1." };
    }
    if ((/^tb1[02-9ac-hj-np-z]{8,100}$/i.test(v)) || (/^[mn2][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(v))) {
      return { kind: "Address", url: "https://signet.mastercoin.org/#/address/" + encodeURIComponent(v) };
    }
    return { error: "Enter a 64-character transaction ID, a numeric block height or a signet address." };
  }

  function show(message, error) {
    result.textContent = message || "";
    result.classList.toggle("error", Boolean(error));
    if (error) input.setAttribute("aria-invalid", "true");
    else input.removeAttribute("aria-invalid");
  }
  function cancelPending() {
    if (pending) pending.abort();
    pending = null;
    submit.disabled = false;
    submit.textContent = "Look up";
  }
  function updateInput() {
    cancelPending();
    show("", false);
    var p = parse(input.value);
    kind.textContent = p.kind || "";
  }
  input.addEventListener("input", updateInput);

  document.querySelectorAll("[data-fill]").forEach(function (button) {
    button.addEventListener("click", function () {
      input.value = button.getAttribute("data-fill");
      updateInput();
      input.focus();
    });
  });

  form.addEventListener("submit", async function (e) {
    e.preventDefault();
    cancelPending();
    var p = parse(input.value);
    if (p.error) {
      show(p.error, true);
      input.focus();
      return;
    }
    show("", false);
    if (p.url) {
      window.location.assign(p.url);
      return;
    }
    var controller = new AbortController();
    pending = controller;
    var timer = setTimeout(function () { controller.abort(); }, 10000);
    submit.disabled = true;
    submit.textContent = "Finding…";
    show("Finding signet block " + p.block + " on mempool.space…", false);
    try {
      var response = await fetch("https://mempool.space/signet/api/block-height/" + encodeURIComponent(p.block), {
        signal: controller.signal, credentials: "omit", referrerPolicy: "no-referrer"
      });
      if (!response.ok) {
        var err = new Error("block");
        err.status = response.status;
        throw err;
      }
      var hash = (await response.text()).trim();
      if (!/^[0-9a-fA-F]{64}$/.test(hash)) throw new Error("invalid block hash");
      if (pending !== controller) return;
      window.location.assign("https://mempool.space/signet/block/" + hash);
    } catch (err) {
      if (pending !== controller) return;
      show(err.status === 404
        ? "Signet block " + p.block + " was not found."
        : "Could not look up that block. Open mempool.space to search for it.", true);
    } finally {
      clearTimeout(timer);
      if (pending === controller) {
        pending = null;
        submit.disabled = false;
        submit.textContent = "Look up";
      }
    }
  });
  window.addEventListener("pageshow", function () {
    cancelPending();
    if (!result.classList.contains("error")) show("", false);
  });

  document.addEventListener("keydown", function (e) {
    if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey) return;
    var t = e.target;
    if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
    e.preventDefault();
    input.focus();
  });

  var liveButton = document.getElementById("live-check");
  var liveResult = document.getElementById("live-result");
  liveButton.addEventListener("click", async function () {
    var controller = new AbortController();
    var timer = setTimeout(function () { controller.abort(); }, 8000);
    liveButton.disabled = true;
    liveResult.textContent = "";
    try {
      var response = await fetch("https://signet-api.mastercoin.org/summary", {
        headers: { Accept: "application/json" },
        signal: controller.signal, credentials: "omit", referrerPolicy: "no-referrer"
      });
      if (!response.ok) throw new Error("unavailable");
      var data = await response.json();
      if (!Number.isSafeInteger(data.tip_height) || data.tip_height < 0) throw new Error("no height");
      liveResult.textContent = "Signet test network: block " + data.tip_height.toLocaleString("en-US") + ".";
    } catch (e) {
      liveResult.textContent = "";
    } finally {
      clearTimeout(timer);
      liveButton.disabled = false;
    }
  });
})();