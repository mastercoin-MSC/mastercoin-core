(function () {
  "use strict";

  const filterInput = document.getElementById("docs-filter");
  const catButtons = Array.from(document.querySelectorAll(".docs-cat-pill"));
  const countEl = document.getElementById("docs-count");
  if (filterInput || catButtons.length) {
    const cards = Array.from(document.querySelectorAll(".doc-card"));
    const sections = Array.from(document.querySelectorAll(".docs-cat"));
    const empty = document.getElementById("docs-empty");
    const total = cards.length;
    let activeCat = "all";

    function applyFilter() {
      const q = filterInput ? filterInput.value.trim().toLowerCase() : "";
      let shown = 0;
      cards.forEach((card) => {
        const cat = card.getAttribute("data-cat") || "";
        const catMatch = activeCat === "all" || cat === activeCat;
        const textMatch = !q || (card.textContent || "").toLowerCase().includes(q);
        const match = catMatch && textMatch;
        card.hidden = !match;
        if (match) shown += 1;
      });
      sections.forEach((sec) => {
        sec.hidden = !Array.from(sec.querySelectorAll(".doc-card")).some((c) => !c.hidden);
      });
      if (empty) empty.hidden = shown > 0;
      if (countEl) {
        countEl.textContent = "Showing " + shown + " of " + total + " specifications";
      }
    }

    if (filterInput) {
      filterInput.addEventListener("input", applyFilter);
    }
    catButtons.forEach((btn) => {
      btn.addEventListener("click", () => {
        activeCat = btn.getAttribute("data-cat") || "all";
        catButtons.forEach((b) => {
          const isOn = b === btn;
          b.classList.toggle("is-active", isOn);
          b.setAttribute("aria-pressed", isOn ? "true" : "false");
        });
        applyFilter();
      });
    });
  }

  const tocLinks = Array.from(document.querySelectorAll(".doc-toc a[href^='#']"));
  if (tocLinks.length && "IntersectionObserver" in window) {
    const targets = tocLinks
      .map((a) => document.getElementById(a.getAttribute("href").slice(1)))
      .filter(Boolean);
    const byId = new Map(tocLinks.map((a) => [a.getAttribute("href").slice(1), a]));
    const obs = new IntersectionObserver(
      (entries) => {
        const visible = entries.find((e) => e.isIntersecting);
        if (!visible) return;
        tocLinks.forEach((a) => a.classList.remove("active"));
        const active = byId.get(visible.target.id);
        if (active) active.classList.add("active");
      },
      { rootMargin: "-76px 0px -70% 0px", threshold: 0 }
    );
    targets.forEach((t) => obs.observe(t));
  }
})();
