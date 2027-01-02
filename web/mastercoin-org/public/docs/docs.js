(function () {
  "use strict";

  const filterInput = document.getElementById("docs-filter");
  if (filterInput) {
    const cards = Array.from(document.querySelectorAll(".doc-card"));
    const sections = Array.from(document.querySelectorAll(".docs-cat"));
    const empty = document.getElementById("docs-empty");
    filterInput.addEventListener("input", () => {
      const q = filterInput.value.trim().toLowerCase();
      let shown = 0;
      cards.forEach((card) => {
        const hay = (card.textContent || "").toLowerCase();
        const match = !q || hay.includes(q);
        card.hidden = !match;
        if (match) shown += 1;
      });
      sections.forEach((sec) => {
        sec.hidden = !Array.from(sec.querySelectorAll(".doc-card")).some((c) => !c.hidden);
      });
      if (empty) empty.hidden = shown > 0;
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
