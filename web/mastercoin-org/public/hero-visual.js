/* Mastercoin Hero Visual Engine — Living Sapphire Mesh & Proof Flow Stage
 * Zero external dependencies, strict-CSP safe:
 *   - zero innerHTML / outerHTML / insertAdjacentHTML / eval
 *   - zero element.style.* mutations
 *   - zero network requests (syncs with app.js via CustomEvents)
 * Respects prefers-reduced-motion and pauses when hidden or off-screen.
 */
(function () {
  "use strict";

  var root = document.documentElement;
  var mediaDark = window.matchMedia("(prefers-color-scheme: dark)");
  var mediaReduce = window.matchMedia("(prefers-reduced-motion: reduce)");

  function isDark() {
    var attr = root.getAttribute("data-theme");
    if (attr === "dark") return true;
    if (attr === "light") return false;
    return mediaDark.matches;
  }

  function reducedMotion() {
    return mediaReduce.matches;
  }

  function dpr() {
    return Math.min(window.devicePixelRatio || 1, 2);
  }

  function clamp(v, lo, hi) {
    return v < lo ? lo : v > hi ? hi : v;
  }

  function lerp(a, b, t) {
    return a + (b - a) * t;
  }

  function smoothstep(edge0, edge1, x) {
    var t = clamp((x - edge0) / (edge1 - edge0), 0, 1);
    return t * t * (3 - 2 * t);
  }

  /* Simple deterministic PRNG so the Merkle lattice stays balanced across loads. */
  function mulberry32(seed) {
    var a = seed >>> 0;
    return function () {
      a |= 0;
      a = (a + 0x6d2b79f5) | 0;
      var t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  /* ------------------------------------------------------------------ *
   * Component A: Full-bleed pointer-reactive Sapphire Merkle Lattice   *
   * ------------------------------------------------------------------ */
  function initHeroLattice() {
    var canvas = document.getElementById("hero-canvas");
    var hero = canvas && canvas.closest(".hero");
    if (!canvas || !hero || !canvas.getContext) return null;

    var ctx = canvas.getContext("2d");
    if (!ctx) return null;

    var width = 0;
    var height = 0;
    var scale = 1;
    var nodes = [];
    var edges = [];
    var adj = [];
    var packets = [];
    var ripples = [];

    var pointer = { x: -9999, y: -9999, tx: -9999, ty: -9999, active: false, alpha: 0 };
    var visible = true;
    var rafId = 0;
    var lastTime = 0;
    var clock = 0;

    function buildGraph() {
      var isWide = width >= 640;
      var targetCount = isWide ? 36 : 18;
      var cols = isWide ? 9 : 6;
      var rows = isWide ? 4 : 3;
      var rng = mulberry32(isWide ? 20130731 : 20270102);

      nodes = [];
      edges = [];
      adj = [];
      packets = [];
      ripples = [];

      var cellW = width / cols;
      var cellH = height / rows;
      for (var r = 0; r < rows; r++) {
        for (var c = 0; c < cols; c++) {
          if (nodes.length >= targetCount) break;
          var padX = cellW * (0.16 + rng() * 0.68);
          var padY = cellH * (0.18 + rng() * 0.64);
          var bx = c * cellW + padX;
          var by = r * cellH + padY;
          /* Slight organic bias toward the right visual stage on desktop. */
          if (isWide && bx < width * 0.35 && rng() < 0.32) {
            bx = width * (0.48 + rng() * 0.48);
          }
          var idx = nodes.length;
          nodes.push({
            bx: bx,
            by: by,
            x: bx,
            y: by,
            phase: rng() * Math.PI * 2,
            speed: 0.28 + rng() * 0.45,
            ampX: 4 + rng() * 8,
            ampY: 3 + rng() * 7,
            radius: 1.9 + rng() * 1.4,
            hub: false,
            glow: 0
          });
          adj.push([]);
        }
      }

      /* Pick 7 distributed anchor hubs (5 on mobile) weighted toward center-right. */
      var hubGoal = Math.min(isWide ? 7 : 5, nodes.length);
      var ranked = nodes.map(function (n, i) {
        var score = (n.bx / Math.max(width, 1)) * 0.72 + (i % 3 === 1 ? 0.35 : 0) + (rng() * 0.25);
        return { i: i, score: score };
      });
      ranked.sort(function (a, b) { return b.score - a.score; });
      var chosen = [];
      for (var h = 0; h < ranked.length && chosen.length < hubGoal; h++) {
        var cand = nodes[ranked[h].i];
        var ok = true;
        for (var j = 0; j < chosen.length; j++) {
          var other = nodes[chosen[j]];
          if (Math.hypot(cand.bx - other.bx, cand.by - other.by) < (isWide ? 145 : 95)) {
            ok = false;
            break;
          }
        }
        if (ok) {
          cand.hub = true;
          cand.radius = 3.6;
          chosen.push(ranked[h].i);
        }
      }

      var maxDist = isWide ? 195 : 150;
      var maxDeg = isWide ? 4 : 3;
      var seen = Object.create(null);

      for (var i = 0; i < nodes.length; i++) {
        var dists = [];
        for (var k = 0; k < nodes.length; k++) {
          if (i === k) continue;
          var d = Math.hypot(nodes[i].bx - nodes[k].bx, nodes[i].by - nodes[k].by);
          if (d <= maxDist) dists.push({ k: k, d: d });
        }
        dists.sort(function (a, b) { return a.d - b.d; });
        for (var m = 0; m < dists.length && adj[i].length < maxDeg; m++) {
          var nb = dists[m].k;
          if (adj[nb].length >= maxDeg + 1) continue;
          var key = i < nb ? i + "-" + nb : nb + "-" + i;
          if (seen[key]) continue;
          seen[key] = 1;
          edges.push({ a: i, b: nb, baseLen: dists[m].d });
          adj[i].push(nb);
          adj[nb].push(i);
        }
      }

      /* Spawn glowing settlement packets traveling along connected edges. */
      var pktCount = isWide ? 9 : 5;
      var validStarts = [];
      for (var vi = 0; vi < adj.length; vi++) {
        if (adj[vi].length > 0) validStarts.push(vi);
      }
      if (validStarts.length > 0) {
        for (var p = 0; p < pktCount; p++) {
          var from = validStarts[Math.floor(rng() * validStarts.length)];
          var nbs = adj[from];
          var to = nbs[Math.floor(rng() * nbs.length)];
          packets.push({
            from: from,
            to: to,
            t: rng(),
            speed: 0.34 + rng() * 0.38,
            emerald: p % 3 === 0,
            prevFrom: -1
          });
        }
      }
    }

    function resize() {
      var rect = hero.getBoundingClientRect();
      var nextW = Math.max(Math.round(rect.width), 300);
      var nextH = Math.max(Math.round(rect.height), 260);
      var nextScale = dpr();
      if (nextW === width && nextH === height && nextScale === scale && nodes.length > 0) return;

      width = nextW;
      height = nextH;
      scale = nextScale;
      canvas.width = Math.round(width * scale);
      canvas.height = Math.round(height * scale);
      buildGraph();
      draw(0);
    }

    function updatePositions(dt) {
      clock += dt;
      for (var i = 0; i < nodes.length; i++) {
        var n = nodes[i];
        n.x = n.bx + Math.sin(clock * n.speed + n.phase) * n.ampX;
        n.y = n.by + Math.cos(clock * n.speed * 0.85 + n.phase * 1.3) * n.ampY;
        if (n.glow > 0) n.glow = Math.max(0, n.glow - dt * 1.5);
      }

      /* Smoothly track pointer spotlight. */
      var targetAlpha = pointer.active ? 1 : 0;
      pointer.alpha = lerp(pointer.alpha, targetAlpha, Math.min(1, dt * 6));
      if (pointer.active) {
        pointer.x = lerp(pointer.x, pointer.tx, Math.min(1, dt * 10));
        pointer.y = lerp(pointer.y, pointer.ty, Math.min(1, dt * 10));
      }

      for (var p = 0; p < packets.length; p++) {
        var pk = packets[p];
        pk.t += pk.speed * dt;
        if (pk.t >= 1) {
          var arrived = pk.to;
          var nNode = nodes[arrived];
          if (nNode) {
            nNode.glow = Math.min(1, nNode.glow + 0.85);
            ripples.push({
              x: nNode.x,
              y: nNode.y,
              r: nNode.hub ? 5 : 3,
              maxR: nNode.hub ? 28 : 18,
              alpha: 0.72,
              emerald: pk.emerald
            });
          }
          var options = adj[arrived] || [];
          if (options.length > 0) {
            var nextChoices = options.filter(function (id) { return id !== pk.from; });
            var pool = nextChoices.length > 0 ? nextChoices : options;
            pk.prevFrom = pk.from;
            pk.from = arrived;
            pk.to = pool[Math.floor((Math.sin(clock * 17.3 + p * 9.7) * 0.5 + 0.5) * pool.length) % pool.length];
            pk.t = 0;
          } else {
            pk.t = 0;
          }
        }
      }

      for (var ri = ripples.length - 1; ri >= 0; ri--) {
        var rp = ripples[ri];
        rp.r += dt * 36;
        rp.alpha -= dt * 1.1;
        if (rp.alpha <= 0 || rp.r >= rp.maxR) ripples.splice(ri, 1);
      }
    }

    function textZoneAtten(x) {
      /* Softly attenuate behind the left headline column on wide screens for crisp readability. */
      if (width < 760) return 0.72;
      return lerp(0.32, 1.0, smoothstep(width * 0.14, width * 0.56, x));
    }

    function drawHexOrDiamond(x, y, r, isHex) {
      ctx.beginPath();
      if (isHex) {
        for (var s = 0; s < 6; s++) {
          var a = (Math.PI / 3) * s - Math.PI / 6;
          var px = x + Math.cos(a) * r;
          var py = y + Math.sin(a) * r;
          if (s === 0) ctx.moveTo(px, py);
          else ctx.lineTo(px, py);
        }
      } else {
        ctx.moveTo(x, y - r);
        ctx.lineTo(x + r, y);
        ctx.lineTo(x, y + r);
        ctx.lineTo(x - r, y);
      }
      ctx.closePath();
    }

    function draw(dt) {
      if (!width || !height) return;
      if (dt > 0) updatePositions(dt);

      var dark = isDark();
      ctx.save();
      ctx.setTransform(scale, 0, 0, scale, 0, 0);
      ctx.clearRect(0, 0, width, height);

      /* Dual ambient sapphire radial glows biased right. */
      var g1 = ctx.createRadialGradient(width * 0.74, height * 0.44, 10, width * 0.74, height * 0.44, Math.max(width, height) * 0.46);
      if (dark) {
        g1.addColorStop(0, "rgba(14, 165, 233, 0.22)");
        g1.addColorStop(0.45, "rgba(10, 120, 196, 0.09)");
        g1.addColorStop(1, "rgba(7, 12, 18, 0)");
      } else {
        g1.addColorStop(0, "rgba(10, 120, 196, 0.14)");
        g1.addColorStop(0.5, "rgba(14, 165, 233, 0.05)");
        g1.addColorStop(1, "rgba(244, 247, 250, 0)");
      }
      ctx.fillStyle = g1;
      ctx.fillRect(0, 0, width, height);

      var g2 = ctx.createRadialGradient(width * 0.88, height * 0.16, 4, width * 0.88, height * 0.16, width * 0.3);
      if (dark) {
        g2.addColorStop(0, "rgba(52, 211, 153, 0.10)");
        g2.addColorStop(1, "rgba(7, 12, 18, 0)");
      } else {
        g2.addColorStop(0, "rgba(18, 112, 81, 0.06)");
        g2.addColorStop(1, "rgba(244, 247, 250, 0)");
      }
      ctx.fillStyle = g2;
      ctx.fillRect(0, 0, width, height);

      /* Subtle pointer spotlight halo. */
      if (pointer.alpha > 0.02) {
        var pg = ctx.createRadialGradient(pointer.x, pointer.y, 0, pointer.x, pointer.y, 210);
        if (dark) {
          pg.addColorStop(0, "rgba(56, 189, 248, " + (0.12 * pointer.alpha).toFixed(3) + ")");
          pg.addColorStop(1, "rgba(56, 189, 248, 0)");
        } else {
          pg.addColorStop(0, "rgba(10, 120, 196, " + (0.09 * pointer.alpha).toFixed(3) + ")");
          pg.addColorStop(1, "rgba(10, 120, 196, 0)");
        }
        ctx.fillStyle = pg;
        ctx.fillRect(0, 0, width, height);
      }

      /* Lattice edges */
      ctx.lineWidth = 1;
      for (var ei = 0; ei < edges.length; ei++) {
        var e = edges[ei];
        var na = nodes[e.a];
        var nb = nodes[e.b];
        var mx = (na.x + nb.x) * 0.5;
        var my = (na.y + nb.y) * 0.5;
        var atten = textZoneAtten(mx);
        var boost = 0;
        if (pointer.alpha > 0.02) {
          var pd = Math.hypot(mx - pointer.x, my - pointer.y);
          if (pd < 210) boost = (1 - pd / 210) * pointer.alpha;
        }
        var alpha = (dark ? 0.16 : 0.14) * atten + boost * (dark ? 0.36 : 0.28);
        ctx.strokeStyle = dark
          ? "rgba(86, 195, 246, " + alpha.toFixed(3) + ")"
          : "rgba(0, 91, 153, " + alpha.toFixed(3) + ")";
        ctx.beginPath();
        ctx.moveTo(na.x, na.y);
        ctx.lineTo(nb.x, nb.y);
        ctx.stroke();
      }

      /* Pointer tethers to 3 nearest nodes */
      if (pointer.alpha > 0.05) {
        var nearest = nodes.map(function (n, idx) {
          return { idx: idx, d: Math.hypot(n.x - pointer.x, n.y - pointer.y) };
        }).filter(function (o) { return o.d < 220; });
        nearest.sort(function (a, b) { return a.d - b.d; });
        for (var ti = 0; ti < Math.min(3, nearest.length); ti++) {
          var tn = nodes[nearest[ti].idx];
          var ta = (1 - nearest[ti].d / 220) * (dark ? 0.34 : 0.25) * pointer.alpha;
          ctx.strokeStyle = dark
            ? "rgba(103, 232, 249, " + ta.toFixed(3) + ")"
            : "rgba(10, 120, 196, " + ta.toFixed(3) + ")";
          ctx.setLineDash([3, 4]);
          ctx.beginPath();
          ctx.moveTo(pointer.x, pointer.y);
          ctx.lineTo(tn.x, tn.y);
          ctx.stroke();
        }
        ctx.setLineDash([]);
      }

      /* Arrival ripples */
      for (var ri = 0; ri < ripples.length; ri++) {
        var rp = ripples[ri];
        var ra = rp.alpha * textZoneAtten(rp.x) * (dark ? 0.72 : 0.56);
        ctx.strokeStyle = rp.emerald
          ? (dark ? "rgba(52, 211, 153, " + ra.toFixed(3) + ")" : "rgba(18, 112, 81, " + ra.toFixed(3) + ")")
          : (dark ? "rgba(56, 189, 248, " + ra.toFixed(3) + ")" : "rgba(10, 120, 196, " + ra.toFixed(3) + ")");
        ctx.lineWidth = 1.25;
        ctx.beginPath();
        ctx.arc(rp.x, rp.y, rp.r, 0, Math.PI * 2);
        ctx.stroke();
      }

      /* Nodes & geometric anchor hubs */
      for (var ni = 0; ni < nodes.length; ni++) {
        var n = nodes[ni];
        var nAtt = textZoneAtten(n.x);
        var pBoost = 0;
        if (pointer.alpha > 0.02) {
          var npd = Math.hypot(n.x - pointer.x, n.y - pointer.y);
          if (npd < 190) pBoost = (1 - npd / 190) * pointer.alpha;
        }
        var na2 = (dark ? 0.42 : 0.34) * nAtt + n.glow * 0.45 + pBoost * 0.38;
        if (n.hub) {
          /* Faint concentric ring around anchor hub */
          var ringR = 9 + Math.sin(clock * 1.4 + n.phase) * 1.8 + n.glow * 5;
          ctx.strokeStyle = dark
            ? "rgba(56, 189, 248, " + ((0.22 * nAtt) + n.glow * 0.3 + pBoost * 0.25).toFixed(3) + ")"
            : "rgba(0, 91, 153, " + ((0.18 * nAtt) + n.glow * 0.24 + pBoost * 0.2).toFixed(3) + ")";
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.arc(n.x, n.y, ringR, 0, Math.PI * 2);
          ctx.stroke();

          drawHexOrDiamond(n.x, n.y, n.radius + 1.2, ni % 2 === 0);
          ctx.fillStyle = dark
            ? "rgba(103, 232, 249, " + clamp(na2, 0.08, 0.92).toFixed(3) + ")"
            : "rgba(0, 91, 153, " + clamp(na2, 0.08, 0.85).toFixed(3) + ")";
          ctx.fill();
        } else {
          ctx.fillStyle = dark
            ? "rgba(125, 211, 252, " + clamp(na2, 0.08, 0.88).toFixed(3) + ")"
            : "rgba(10, 120, 196, " + clamp(na2, 0.08, 0.78).toFixed(3) + ")";
          ctx.beginPath();
          ctx.arc(n.x, n.y, n.radius + n.glow * 1.1, 0, Math.PI * 2);
          ctx.fill();
        }
      }

      /* Glowing traveling packets with tapered trails */
      for (var pi = 0; pi < packets.length; pi++) {
        var pk = packets[pi];
        var f = nodes[pk.from];
        var to = nodes[pk.to];
        if (!f || !to) continue;
        var px = lerp(f.x, to.x, pk.t);
        var py = lerp(f.y, to.y, pk.t);
        var tTail = Math.max(0, pk.t - 0.28);
        var tx = lerp(f.x, to.x, tTail);
        var ty = lerp(f.y, to.y, tTail);
        var pAtt = textZoneAtten(px);

        var colRGB = pk.emerald
          ? (dark ? "52, 211, 153" : "18, 112, 81")
          : (dark ? "56, 189, 248" : "10, 120, 196");

        var grad = ctx.createLinearGradient(tx, ty, px, py);
        grad.addColorStop(0, "rgba(" + colRGB + ", 0)");
        grad.addColorStop(1, "rgba(" + colRGB + ", " + (0.85 * pAtt).toFixed(3) + ")");
        ctx.strokeStyle = grad;
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.moveTo(tx, ty);
        ctx.lineTo(px, py);
        ctx.stroke();

        ctx.fillStyle = "rgba(" + colRGB + ", " + (0.28 * pAtt).toFixed(3) + ")";
        ctx.beginPath();
        ctx.arc(px, py, 6, 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = dark
          ? "rgba(240, 249, 255, " + (0.95 * pAtt).toFixed(3) + ")"
          : "rgba(" + colRGB + ", " + (0.95 * pAtt).toFixed(3) + ")";
        ctx.beginPath();
        ctx.arc(px, py, 2.2, 0, Math.PI * 2);
        ctx.fill();
      }

      ctx.restore();
    }

    function stop() {
      if (rafId) {
        cancelAnimationFrame(rafId);
        rafId = 0;
      }
    }

    function tick(now) {
      if (!visible || document.hidden || reducedMotion()) {
        stop();
        return;
      }
      var dt = lastTime ? Math.min((now - lastTime) / 1000, 0.05) : 0.016;
      lastTime = now;
      draw(dt);
      rafId = requestAnimationFrame(tick);
    }

    function start() {
      if (reducedMotion()) {
        stop();
        draw(0);
        return;
      }
      if (!visible || document.hidden || rafId) return;
      lastTime = 0;
      rafId = requestAnimationFrame(tick);
    }

    hero.addEventListener("pointermove", function (ev) {
      var rect = hero.getBoundingClientRect();
      pointer.tx = ev.clientX - rect.left;
      pointer.ty = ev.clientY - rect.top;
      if (!pointer.active) {
        pointer.x = pointer.tx;
        pointer.y = pointer.ty;
      }
      pointer.active = true;
    });
    hero.addEventListener("pointerleave", function () {
      pointer.active = false;
    });

    if (window.ResizeObserver) {
      new ResizeObserver(resize).observe(hero);
    } else {
      window.addEventListener("resize", resize);
    }

    if (window.IntersectionObserver) {
      new IntersectionObserver(function (entries) {
        visible = entries[0] ? entries[0].isIntersecting : true;
        if (visible) start();
        else stop();
      }, { threshold: 0.02 }).observe(hero);
    }

    document.addEventListener("visibilitychange", function () {
      if (document.hidden) stop();
      else start();
    });

    resize();
    start();

    return {
      redraw: function () { draw(0); },
      syncMotion: function () {
        if (reducedMotion()) { stop(); draw(0); }
        else start();
      }
    };
  }

  /* ------------------------------------------------------------------ *
   * Component B: Animated 3-Stage Cryptographic Proof Flow Stage       *
   * ------------------------------------------------------------------ */
  var MODE_CFG = {
    live: {
      badge: "SIGNET LIVE · PLONKY3 STARK · ZERO TRUSTED SETUP",
      leftLabel: "TX INPUT",
      leftSub: "Signet MCPT",
      centerLabel: "STARK SEAL",
      centerSub: "Plonky3 Hash",
      rightLabel: "BITCOIN L1",
      rightSub: "Block #336,583",
      verifiedText: "✓ VERIFIED"
    },
    msc1: {
      badge: "UNIFIED BECH32M · FIXED v0 / v1 PAYLOAD · MSC1",
      leftLabel: "UNIFIED ADDR",
      leftSub: "msc1 / smsc1",
      centerLabel: "CODEC CHECK",
      centerSub: "BIP-350 v0/v1",
      rightLabel: "STARK ROUTE",
      rightSub: "33B / 66B",
      verifiedText: "✓ ROUTED"
    },
    opret: {
      badge: "CLASS C OP_RETURN · 20B PACKET · 0 UTXO BLOAT",
      leftLabel: "TX INPUT",
      leftSub: "Simple Send",
      centerLabel: "OP_RETURN",
      centerSub: "6a14 · \"omni\"",
      rightLabel: "BITCOIN L1",
      rightSub: "v0.12.0.1 L1",
      verifiedText: "✓ SETTLED"
    },
    pq: {
      badge: "PQ LAYER · HASH-ONLY SOUNDNESS · NO TRUSTED SETUP",
      leftLabel: "PQ WITNESS",
      leftSub: "Hash-Based",
      centerLabel: "SEAL ENGINE",
      centerSub: "STARK / QSB",
      rightLabel: "BITCOIN L1",
      rightSub: "MAINNET #981,797",
      verifiedText: "✓ VERIFIED"
    },
    safety: {
      badge: "CUSTODY SAFETY · PHASE 3 WIRE CODECS · SPEC-ONLY",
      leftLabel: "HOT WALLET",
      leftSub: "Bounded Key",
      centerLabel: "TIME LOCK",
      centerSub: "Type 10–14",
      rightLabel: "GUARDIAN",
      rightSub: "Cold Recovery",
      verifiedText: "✓ GUARDED"
    }
  };

  function shortTag(tag, fallback) {
    if (!tag) return fallback;
    var s = String(tag).replace(/\s+/g, " ").trim();
    return s.length > 18 ? s.slice(0, 17) + "…" : s;
  }

  function extractBlockFromMeta(meta) {
    if (!Array.isArray(meta)) return null;
    for (var i = 0; i < meta.length; i++) {
      var m = String(meta[i] || "");
      var match = m.match(/(?:Block|Mainnet:? Block)\s+([0-9,]+)/i);
      if (match) return "#" + match[1];
    }
    return null;
  }

  function initProofStage() {
    var canvas = document.getElementById("proof-stage-canvas");
    var badgeEl = document.getElementById("proof-stage-badge");
    var replayBtn = document.getElementById("btn-proof-pulse");
    if (!canvas || !canvas.getContext) return null;

    var ctx = canvas.getContext("2d");
    if (!ctx) return null;

    var width = 0;
    var height = 0;
    var scale = 1;
    var visible = true;
    var rafId = 0;
    var lastTime = 0;
    var clock = 0;
    var spinAngle = 0;
    var spinBoost = 0;
    var centerFlash = 0;
    var blockHalo = 0;
    var blockTextAlpha = 0;
    var emitTimer = 0.55;
    var liveTip = null;

    var state = {
      mode: "live",
      tag: "",
      meta: []
    };

    var pulses = [];
    var stageRipples = [];

    function activeConfig() {
      var base = MODE_CFG[state.mode] || MODE_CFG.live;
      var rightSub = base.rightSub;
      var centerSub = state.tag ? shortTag(state.tag, base.centerSub) : base.centerSub;
      var metaBlock = extractBlockFromMeta(state.meta);
      if (state.mode === "live") {
        if (metaBlock) rightSub = "Block " + metaBlock;
        else if (liveTip) rightSub = "Tip #" + liveTip.toLocaleString("en-US");
        if (state.tag && /PQSB/i.test(state.tag)) centerSub = "PQSB-SegWit";
        else if (state.tag && /MCPR1/i.test(state.tag)) centerSub = "MCPR1 PoR";
      } else if (state.mode === "pq" && metaBlock) {
        rightSub = "Block " + metaBlock;
      }
      return {
        badge: base.badge,
        leftLabel: base.leftLabel,
        leftSub: base.leftSub,
        centerLabel: base.centerLabel,
        centerSub: centerSub,
        rightLabel: base.rightLabel,
        rightSub: rightSub,
        verifiedText: base.verifiedText
      };
    }

    function updateBadge() {
      if (badgeEl) badgeEl.textContent = activeConfig().badge;
    }

    function spawnPulse(immediateBoost) {
      if (reducedMotion()) {
        draw(0);
        return;
      }
      /* Keep at most 4 active pulses to stay calm and readable. */
      if (pulses.length >= 4) pulses.shift();
      pulses.push({
        phase: "in", // "in" (left -> center) | "out" (center -> right)
        p: 0,
        speed: immediateBoost ? 1.55 : 1.05
      });
      if (immediateBoost) {
        spinBoost = Math.max(spinBoost, 2.8);
      }
    }

    function resize() {
      var rect = canvas.getBoundingClientRect();
      var nextW = Math.max(Math.round(rect.width), 280);
      var nextH = Math.max(Math.round(rect.height), 120);
      var nextScale = dpr();
      if (nextW === width && nextH === height && nextScale === scale) return;
      width = nextW;
      height = nextH;
      scale = nextScale;
      canvas.width = Math.round(width * scale);
      canvas.height = Math.round(height * scale);
      draw(0);
    }

    function roundRectPath(x, y, w, h, r) {
      ctx.beginPath();
      ctx.moveTo(x + r, y);
      ctx.lineTo(x + w - r, y);
      ctx.quadraticCurveTo(x + w, y, x + w, y + r);
      ctx.lineTo(x + w, y + h - r);
      ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
      ctx.lineTo(x + r, y + h);
      ctx.quadraticCurveTo(x, y + h, x, y + h - r);
      ctx.lineTo(x, y + r);
      ctx.quadraticCurveTo(x, y, x + r, y);
      ctx.closePath();
    }

    function drawLeftGlyph(x, y, r, mode) {
      ctx.save();
      ctx.strokeStyle = "#38bdf8";
      ctx.fillStyle = "rgba(10, 120, 196, 0.22)";
      ctx.lineWidth = 1.6;

      /* Subtle containing ring */
      ctx.beginPath();
      ctx.arc(x, y, r, 0, Math.PI * 2);
      ctx.fill();
      ctx.strokeStyle = "rgba(56, 189, 248, 0.45)";
      ctx.stroke();

      ctx.strokeStyle = "#e0f2fe";
      ctx.fillStyle = "#38bdf8";
      if (mode === "msc1") {
        /* Bech32m layered envelope */
        roundRectPath(x - 10, y - 6.5, 20, 13, 2.5);
        ctx.stroke();
        ctx.beginPath();
        ctx.moveTo(x - 9, y - 4.5);
        ctx.lineTo(x, y + 1.5);
        ctx.lineTo(x + 9, y - 4.5);
        ctx.stroke();
      } else if (mode === "pq") {
        /* Hexagonal PQ shield crest */
        ctx.beginPath();
        ctx.moveTo(x, y - 10.5);
        ctx.lineTo(x + 8.5, y - 6);
        ctx.lineTo(x + 7.5, y + 3.5);
        ctx.lineTo(x, y + 10.5);
        ctx.lineTo(x - 7.5, y + 3.5);
        ctx.lineTo(x - 8.5, y - 6);
        ctx.closePath();
        ctx.stroke();
        ctx.beginPath();
        ctx.arc(x, y - 0.5, 2.6, 0, Math.PI * 2);
        ctx.fill();
      } else if (mode === "safety") {
        /* Vault lock / key shield */
        roundRectPath(x - 7.5, y - 1.5, 15, 11, 2.2);
        ctx.stroke();
        ctx.beginPath();
        ctx.arc(x, y - 1.5, 4.6, Math.PI, 0, false);
        ctx.stroke();
        ctx.beginPath();
        ctx.arc(x, y + 3.5, 1.8, 0, Math.PI * 2);
        ctx.fill();
      } else {
        /* Mastercoin M + O geometric mark */
        ctx.beginPath();
        ctx.arc(x, y, r * 0.62, 0, Math.PI * 2);
        ctx.strokeStyle = "rgba(125, 211, 252, 0.72)";
        ctx.lineWidth = 1.3;
        ctx.stroke();
        ctx.fillStyle = "#e0f2fe";
        ctx.beginPath();
        ctx.moveTo(x - 7.5, y + 5.5);
        ctx.lineTo(x - 3, y - 6);
        ctx.lineTo(x, y - 1.2);
        ctx.lineTo(x + 3, y - 6);
        ctx.lineTo(x + 7.5, y + 5.5);
        ctx.lineTo(x + 4.3, y + 5.5);
        ctx.lineTo(x + 2.2, y - 0.3);
        ctx.lineTo(x, y + 2.8);
        ctx.lineTo(x - 2.2, y - 0.3);
        ctx.lineTo(x - 4.3, y + 5.5);
        ctx.closePath();
        ctx.fill();
      }
      ctx.restore();
    }

    function drawCenterEngine(x, y, r, flash) {
      ctx.save();
      /* Inner radial energy core */
      var coreGlow = ctx.createRadialGradient(x, y, 2, x, y, r + 14 + flash * 8);
      coreGlow.addColorStop(0, "rgba(52, 211, 153, " + (0.28 + flash * 0.45).toFixed(3) + ")");
      coreGlow.addColorStop(0.45, "rgba(56, 189, 248, " + (0.18 + flash * 0.25).toFixed(3) + ")");
      coreGlow.addColorStop(1, "rgba(6, 16, 25, 0)");
      ctx.fillStyle = coreGlow;
      ctx.beginPath();
      ctx.arc(x, y, r + 22, 0, Math.PI * 2);
      ctx.fill();

      /* Outer segmented counter-rotating ring (sapphire) */
      ctx.save();
      ctx.translate(x, y);
      ctx.rotate(spinAngle);
      ctx.lineWidth = 2.1;
      for (var i = 0; i < 4; i++) {
        var a0 = i * (Math.PI / 2) + 0.18;
        var a1 = a0 + 1.05;
        ctx.strokeStyle = i % 2 === 0
          ? (flash > 0.2 ? "#6ee7b7" : "#38bdf8")
          : "rgba(56, 189, 248, 0.45)";
        ctx.beginPath();
        ctx.arc(0, 0, r, a0, a1);
        ctx.stroke();
      }
      ctx.restore();

      /* Inner segmented counter-rotating ring (emerald) */
      ctx.save();
      ctx.translate(x, y);
      ctx.rotate(-spinAngle * 1.45);
      ctx.lineWidth = 1.6;
      for (var j = 0; j < 3; j++) {
        var b0 = j * ((Math.PI * 2) / 3) + 0.22;
        var b1 = b0 + 1.35;
        ctx.strokeStyle = "rgba(52, 211, 153, " + (0.58 + flash * 0.42).toFixed(3) + ")";
        ctx.beginPath();
        ctx.arc(0, 0, r * 0.72, b0, b1);
        ctx.stroke();
      }
      ctx.restore();

      /* STARK algebraic folding bars inside the core */
      var barW = 2.6;
      var barGap = 4.6;
      var heights = [0.45, 0.9, 0.65, 1.0, 0.55];
      for (var bi = 0; bi < heights.length; bi++) {
        var osc = reducedMotion() ? 0 : Math.sin(clock * 4.2 + bi * 1.15) * 0.22;
        var bh = clamp(heights[bi] + osc + flash * 0.25, 0.3, 1.1) * (r * 0.54);
        var bx = x + (bi - 2) * barGap - barW * 0.5;
        var by = y - bh * 0.5;
        ctx.fillStyle = bi % 2 === 0
          ? (flash > 0.25 ? "#a7f3d0" : "#67e8f9")
          : "#34d399";
        roundRectPath(bx, by, barW, bh, 1.2);
        ctx.fill();
      }
      ctx.restore();
    }

    function drawBitcoinBlock(x, y, s, halo) {
      ctx.save();
      if (halo > 0.02) {
        var hg = ctx.createRadialGradient(x, y, s * 0.3, x, y, s * 2.25);
        hg.addColorStop(0, "rgba(52, 211, 153, " + (0.36 * halo).toFixed(3) + ")");
        hg.addColorStop(1, "rgba(52, 211, 153, 0)");
        ctx.fillStyle = hg;
        ctx.beginPath();
        ctx.arc(x, y, s * 2.25, 0, Math.PI * 2);
        ctx.fill();
      }

      var topY = y - s;
      var midTopY = y - s * 0.44;
      var midBotY = y + s * 0.56;
      var botY = y + s * 1.05;
      var sideX = s * 0.94;

      /* Top face */
      ctx.beginPath();
      ctx.moveTo(x, topY);
      ctx.lineTo(x + sideX, midTopY);
      ctx.lineTo(x, y + s * 0.12);
      ctx.lineTo(x - sideX, midTopY);
      ctx.closePath();
      ctx.fillStyle = halo > 0.25 ? "rgba(52, 211, 153, 0.34)" : "rgba(56, 189, 248, 0.24)";
      ctx.fill();

      /* Left face */
      ctx.beginPath();
      ctx.moveTo(x - sideX, midTopY);
      ctx.lineTo(x, y + s * 0.12);
      ctx.lineTo(x, botY);
      ctx.lineTo(x - sideX, midBotY);
      ctx.closePath();
      ctx.fillStyle = "rgba(0, 91, 153, 0.48)";
      ctx.fill();

      /* Right face */
      ctx.beginPath();
      ctx.moveTo(x + sideX, midTopY);
      ctx.lineTo(x, y + s * 0.12);
      ctx.lineTo(x, botY);
      ctx.lineTo(x + sideX, midBotY);
      ctx.closePath();
      ctx.fillStyle = "rgba(6, 59, 82, 0.72)";
      ctx.fill();

      /* Crisp rim wireframe */
      ctx.strokeStyle = halo > 0.2 ? "rgba(110, 231, 183, 0.95)" : "rgba(103, 232, 249, 0.72)";
      ctx.lineWidth = 1.3;
      ctx.beginPath();
      ctx.moveTo(x, topY);
      ctx.lineTo(x + sideX, midTopY);
      ctx.lineTo(x + sideX, midBotY);
      ctx.lineTo(x, botY);
      ctx.lineTo(x - sideX, midBotY);
      ctx.lineTo(x - sideX, midTopY);
      ctx.closePath();
      ctx.stroke();

      ctx.strokeStyle = "rgba(125, 211, 252, 0.42)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(x - sideX, midTopY);
      ctx.lineTo(x, y + s * 0.12);
      ctx.lineTo(x + sideX, midTopY);
      ctx.moveTo(x, y + s * 0.12);
      ctx.lineTo(x, botY);
      ctx.stroke();

      /* Crisp Bitcoin ₿ emblem */
      ctx.fillStyle = halo > 0.25 ? "#d1fae5" : "#e0f2fe";
      ctx.font = "700 " + Math.round(s * 0.85) + "px \"Inter\", system-ui, sans-serif";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText("₿", x, y + s * 0.04);
      ctx.restore();
    }

    function drawRail(x1, x2, y, isEmerald) {
      ctx.save();
      var g = ctx.createLinearGradient(x1, y, x2, y);
      if (isEmerald) {
        g.addColorStop(0, "rgba(52, 211, 153, 0.18)");
        g.addColorStop(0.5, "rgba(52, 211, 153, 0.55)");
        g.addColorStop(1, "rgba(52, 211, 153, 0.28)");
      } else {
        g.addColorStop(0, "rgba(56, 189, 248, 0.22)");
        g.addColorStop(0.5, "rgba(56, 189, 248, 0.56)");
        g.addColorStop(1, "rgba(56, 189, 248, 0.2)");
      }
      ctx.strokeStyle = g;
      ctx.lineWidth = 1.6;
      ctx.beginPath();
      ctx.moveTo(x1, y - 3.5);
      ctx.lineTo(x2, y - 3.5);
      ctx.moveTo(x1, y + 3.5);
      ctx.lineTo(x2, y + 3.5);
      ctx.stroke();

      /* Faint animated chevrons traveling down the rail */
      var span = x2 - x1;
      var offset = reducedMotion() ? 0.5 : (clock * 0.55) % 1;
      ctx.strokeStyle = isEmerald ? "rgba(110, 231, 183, 0.42)" : "rgba(125, 211, 252, 0.36)";
      ctx.lineWidth = 1.25;
      for (var c = 0; c < 3; c++) {
        var frac = (c / 3 + offset) % 1;
        var cx = x1 + span * frac;
        ctx.beginPath();
        ctx.moveTo(cx - 3.5, y - 3.5);
        ctx.lineTo(cx + 1.5, y);
        ctx.lineTo(cx - 3.5, y + 3.5);
        ctx.stroke();
      }
      ctx.restore();
    }

    function drawPacketDot(x, y, isEmerald, dirLen) {
      ctx.save();
      var rgb = isEmerald ? "52, 211, 153" : "56, 189, 248";
      var grad = ctx.createLinearGradient(x - dirLen, y, x, y);
      grad.addColorStop(0, "rgba(" + rgb + ", 0)");
      grad.addColorStop(1, "rgba(" + rgb + ", 0.95)");
      ctx.strokeStyle = grad;
      ctx.lineWidth = 3;
      ctx.lineCap = "round";
      ctx.beginPath();
      ctx.moveTo(x - dirLen, y);
      ctx.lineTo(x, y);
      ctx.stroke();

      ctx.fillStyle = "rgba(" + rgb + ", 0.32)";
      ctx.beginPath();
      ctx.arc(x, y, 8.5, 0, Math.PI * 2);
      ctx.fill();

      ctx.fillStyle = isEmerald ? "#ecfdf5" : "#f0f9ff";
      ctx.beginPath();
      ctx.arc(x, y, 3, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    }

    function draw(dt) {
      if (!width || !height) return;
      if (dt > 0) {
        clock += dt;
        spinAngle += dt * (0.95 + spinBoost);
        spinBoost = Math.max(0, spinBoost - dt * 2.2);
        centerFlash = Math.max(0, centerFlash - dt * 1.9);
        blockHalo = Math.max(0, blockHalo - dt * 1.25);
        blockTextAlpha = Math.max(0, blockTextAlpha - dt * 0.72);

        emitTimer -= dt;
        if (emitTimer <= 0) {
          spawnPulse(false);
          emitTimer = 2.4;
        }

        for (var i = pulses.length - 1; i >= 0; i--) {
          var pk = pulses[i];
          pk.p += pk.speed * dt;
          if (pk.p >= 1) {
            if (pk.phase === "in") {
              pk.phase = "out";
              pk.p = 0;
              centerFlash = 1.0;
              spinBoost = Math.max(spinBoost, 2.2);
              stageRipples.push({ which: "center", r: height * 0.16, maxR: height * 0.39, alpha: 0.75, emerald: true });
            } else {
              blockHalo = 1.0;
              blockTextAlpha = 1.0;
              stageRipples.push({ which: "right", r: height * 0.14, maxR: height * 0.36, alpha: 0.85, emerald: true });
              pulses.splice(i, 1);
            }
          }
        }

        for (var ri = stageRipples.length - 1; ri >= 0; ri--) {
          var rp = stageRipples[ri];
          rp.r += dt * 48;
          rp.alpha -= dt * 1.25;
          if (rp.alpha <= 0 || rp.r >= rp.maxR) stageRipples.splice(ri, 1);
        }
      }

      var cfg = activeConfig();
      var compact = width < 400;
      var lx = width * 0.16;
      var cx = width * 0.5;
      var rx = width * 0.84;
      var cy = height * 0.45;
      var leftR = compact ? 18 : 22;
      var centerR = compact ? 25 : 31;
      var cubeS = compact ? 20 : 24;

      ctx.save();
      ctx.setTransform(scale, 0, 0, scale, 0, 0);

      /* Deep sapphire-obsidian cryptographic viewport */
      var bg = ctx.createRadialGradient(cx, cy, 8, cx, cy, width * 0.62);
      bg.addColorStop(0, "#0b2236");
      bg.addColorStop(0.55, "#071420");
      bg.addColorStop(1, "#050d16");
      ctx.fillStyle = bg;
      ctx.fillRect(0, 0, width, height);

      /* Fine technical dot grid inside the stage */
      ctx.fillStyle = "rgba(125, 211, 252, 0.08)";
      var step = 20;
      for (var gx = step * 0.5; gx < width; gx += step) {
        for (var gy = step * 0.5; gy < height; gy += step) {
          ctx.fillRect(gx, gy, 1.1, 1.1);
        }
      }

      /* Dual settlement rails */
      drawRail(lx + leftR + 6, cx - centerR - 8, cy, false);
      drawRail(cx + centerR + 8, rx - cubeS - 8, cy, true);

      /* Expanding confirmation ripples */
      for (var sri = 0; sri < stageRipples.length; sri++) {
        var sr = stageRipples[sri];
        var sx = sr.which === "center" ? cx : rx;
        ctx.strokeStyle = "rgba(52, 211, 153, " + sr.alpha.toFixed(3) + ")";
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        ctx.arc(sx, cy, sr.r, 0, Math.PI * 2);
        ctx.stroke();
      }

      /* Traveling packets (or clean static verified snapshot under reduced motion) */
      if (reducedMotion()) {
        drawPacketDot(lerp(lx + leftR + 6, cx - centerR - 8, 0.58), cy, false, 24);
        drawPacketDot(lerp(cx + centerR + 8, rx - cubeS - 8, 0.58), cy, true, 26);
      } else {
        for (var pi = 0; pi < pulses.length; pi++) {
          var p = pulses[pi];
          if (p.phase === "in") {
            var xIn = lerp(lx + leftR + 6, cx - centerR - 8, p.p);
            drawPacketDot(xIn, cy, false, 26);
          } else {
            var xOut = lerp(cx + centerR + 8, rx - cubeS - 8, p.p);
            drawPacketDot(xOut, cy, true, 28);
          }
        }
      }

      /* 3 stage nodes */
      drawLeftGlyph(lx, cy, leftR, state.mode);
      drawCenterEngine(cx, cy, centerR, reducedMotion() ? 0.35 : centerFlash);
      drawBitcoinBlock(rx, cy, cubeS, reducedMotion() ? 0.65 : blockHalo);

      /* Confirmation pill above Bitcoin cube */
      var vAlpha = reducedMotion() ? 0.92 : blockTextAlpha;
      if (vAlpha > 0.04) {
        ctx.font = "600 " + (compact ? 9 : 9.5) + "px \"JetBrains Mono\", ui-monospace, monospace";
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillStyle = "rgba(110, 231, 183, " + vAlpha.toFixed(3) + ")";
        var vy = cy - cubeS - (compact ? 11 : 13) - (reducedMotion() ? 0 : (1 - vAlpha) * 5);
        ctx.fillText(cfg.verifiedText, rx, vy);
      }

      /* Clean monospace node labels + dynamic sublabels */
      var labelY = height - (compact ? 25 : 29);
      var subY = height - (compact ? 12 : 14);
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";

      var cols = [
        { x: lx, label: cfg.leftLabel, sub: cfg.leftSub, subCol: "#7dd3fc" },
        { x: cx, label: cfg.centerLabel, sub: cfg.centerSub, subCol: "#6ee7b7" },
        { x: rx, label: cfg.rightLabel, sub: cfg.rightSub, subCol: "#7dd3fc" }
      ];
      for (var ci = 0; ci < cols.length; ci++) {
        var col = cols[ci];
        ctx.font = "600 " + (compact ? 9 : 10) + "px \"JetBrains Mono\", ui-monospace, monospace";
        ctx.fillStyle = "#eaf2f8";
        ctx.fillText(col.label, col.x, labelY);
        ctx.font = "500 " + (compact ? 8.5 : 9.5) + "px \"JetBrains Mono\", ui-monospace, monospace";
        ctx.fillStyle = col.subCol;
        ctx.fillText(col.sub, col.x, subY);
      }

      ctx.restore();
    }

    function stop() {
      if (rafId) {
        cancelAnimationFrame(rafId);
        rafId = 0;
      }
    }

    function tick(now) {
      if (!visible || document.hidden || reducedMotion()) {
        stop();
        return;
      }
      var dt = lastTime ? Math.min((now - lastTime) / 1000, 0.05) : 0.016;
      lastTime = now;
      draw(dt);
      rafId = requestAnimationFrame(tick);
    }

    function start() {
      if (reducedMotion()) {
        stop();
        draw(0);
        return;
      }
      if (!visible || document.hidden || rafId) return;
      lastTime = 0;
      rafId = requestAnimationFrame(tick);
    }

    /* Hydrate initial state from existing DOM if app.js already rendered. */
    var activeTab = document.querySelector(".inspector-head [role='tab'][aria-selected='true']");
    if (activeTab) state.mode = activeTab.getAttribute("data-mode") || "live";
    var activeChip = document.querySelector(".slice-chip[aria-pressed='true']");
    if (activeChip) state.tag = activeChip.textContent || "";
    updateBadge();

    window.addEventListener("mc:inspector-change", function (ev) {
      var d = ev && ev.detail ? ev.detail : {};
      state.mode = d.mode || state.mode;
      state.tag = d.tag || "";
      state.meta = Array.isArray(d.meta) ? d.meta : [];
      updateBadge();
      spawnPulse(true);
      if (reducedMotion()) draw(0);
    });

    window.addEventListener("mc:signet-tip", function (ev) {
      var d = ev && ev.detail ? ev.detail : {};
      if (typeof d.tipHeight === "number" && d.tipHeight > 0) {
        liveTip = d.tipHeight;
        if (reducedMotion()) draw(0);
      }
    });

    if (replayBtn) {
      replayBtn.addEventListener("click", function () {
        emitTimer = 2.4;
        spawnPulse(true);
        if (reducedMotion()) draw(0);
      });
    }

    if (window.ResizeObserver) {
      new ResizeObserver(resize).observe(canvas);
    } else {
      window.addEventListener("resize", resize);
    }

    if (window.IntersectionObserver) {
      new IntersectionObserver(function (entries) {
        visible = entries[0] ? entries[0].isIntersecting : true;
        if (visible) start();
        else stop();
      }, { threshold: 0.02 }).observe(canvas);
    }

    document.addEventListener("visibilitychange", function () {
      if (document.hidden) stop();
      else start();
    });

    resize();
    start();

    return {
      redraw: function () { draw(0); },
      syncMotion: function () {
        if (reducedMotion()) { stop(); draw(0); }
        else start();
      }
    };
  }

  function init() {
    var lattice = initHeroLattice();
    var stage = initProofStage();

    var obs = new MutationObserver(function () {
      if (lattice) lattice.redraw();
      if (stage) stage.redraw();
    });
    obs.observe(root, { attributes: true, attributeFilter: ["data-theme"] });

    if (mediaDark.addEventListener) {
      mediaDark.addEventListener("change", function () {
        if (lattice) lattice.redraw();
        if (stage) stage.redraw();
      });
    }
    if (mediaReduce.addEventListener) {
      mediaReduce.addEventListener("change", function () {
        if (lattice) lattice.syncMotion();
        if (stage) stage.syncMotion();
      });
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
