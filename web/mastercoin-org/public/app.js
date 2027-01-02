(function () {
      const root = document.documentElement;
      const mediaDark = window.matchMedia("(prefers-color-scheme: dark)");
      function isDarkEffective() {
        const cur = root.getAttribute("data-theme");
        if (cur === "dark") return true;
        if (cur === "light") return false;
        return mediaDark.matches;
      }
      function updateThemeMeta() {
        const meta = document.querySelector('meta[name="theme-color"]');
        if (meta) meta.setAttribute("content", isDarkEffective() ? "#070c12" : "#f4f7fa");
      }
      try {
        const savedTheme = localStorage.getItem("mastercoin-org-theme") || localStorage.getItem("mc-theme");
        if (savedTheme === "dark" || savedTheme === "light" || savedTheme === "auto") {
          root.setAttribute("data-theme", savedTheme);
        } else {
          root.setAttribute("data-theme", "auto");
        }
      } catch (e) {}
      updateThemeMeta();

      const themeBtn = document.getElementById("btn-theme");
      if (themeBtn) {
        themeBtn.addEventListener("click", function () {
          const next = isDarkEffective() ? "light" : "dark";
          root.setAttribute("data-theme", next);
          try {
            localStorage.setItem("mastercoin-org-theme", next);
            localStorage.setItem("mc-theme", next);
          } catch (e) {}
          updateThemeMeta();
        });
      }
      if (mediaDark.addEventListener) {
        mediaDark.addEventListener("change", updateThemeMeta);
      }

      const menuBtn = document.getElementById("btn-menu");
      const drawer = document.getElementById("mobile-drawer");
      if (menuBtn && drawer) {
        menuBtn.addEventListener("click", function () {
          const open = drawer.classList.toggle("open");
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

      const INSPECT = {
        live: {
          label: "LIVE PUBLIC SIGNET PROOFS · CLICK TO VERIFY ON-CHAIN",
          segments: [
            "aac37878…d8d9",
            "  ",
            "bd16d3aa…1dd3",
            "  ",
            "3fa35519…399b",
            "  ",
            "e982190e…d606f"
          ],
          slices: [
            {
              segIdx: 0,
              tag: "Shield 0.10 MSC",
              title: "Shield 0.10 MSC (Plonky3 STARK Reveal)",
              desc: "Verified by Mastercoin Core #767 consensus log on public Bitcoin Signet at block 336,583. Zero trusted setup.",
              meta: ["Block 336,583", "Mode: MCPT Shield"],
              txid: "aac3787846d44b3000e371b4f4dd5490893eae98edaf72227e24f0db9db5d8d9"
            },
            {
              segIdx: 2,
              tag: "Private Transfer",
              title: "Private Transfer 0.06 MSC (Shielded Spend)",
              desc: "Hash-only Plonky3 STARK spend hiding sender, receiver, and note linkage inside the Signet shielded pool.",
              meta: ["Block 336,585", "Mode: MCPT Private Transfer"],
              txid: "bd16d3aa3e99ecbf8533e8dd16e48349bbb892502e040d758cd8a407bb2e1dd3"
            },
            {
              segIdx: 4,
              tag: "PQSB-SegWit",
              title: "PQSB-SegWit Rehearsal Spend (2,526 B Witness)",
              desc: "Post-quantum hash-based P2SH-P2WSH spend verified on unmodified public Bitcoin Signet consensus rules.",
              meta: ["Block 336,575", "Script: P2SH-P2WSH"],
              txid: "3fa3551944847a8d66f3fc7f1e9c07cfa67d5b5bfa01bfd47b431892e921399b"
            },
            {
              segIdx: 6,
              tag: "MCPR1 PoR",
              title: "MCPR1 Proof-of-Reserve Anchor ($100,500 / $100,000 mUSD)",
              desc: "Anchored Proof-of-Reserve commitment backing Mastercoin USD (mUSD) managed property on public Signet.",
              meta: ["Block 337,472", "Protocol: MCPR1"],
              txid: "e982190ed40546744a0d12de3dd8932fff6423d800f8817dbd71a188797d606f"
            }
          ]
        },
        msc1: {
          label: "UNIFIED BECH32M ADDRESS (FIXED VERSIONED v0 / v1 PAYLOADS)",
          segments: [
            "msc1",
            "0x00|0x01 ",
            "pk_hash(32B) ",
            "[mcqr_scheme(1B) || mcqr_pq_root(32B)]"
          ],
          slices: [
            {
              tag: "HRP: msc1",
              title: "Network-Scoped Bech32m Prefix",
              desc: "Mainnet uses msc1, Signet uses smsc1, Testnet uses tmsc1, Regtest uses rmsc1. Off-chain mastercoin-shielded pool addresses are evicted onto mscpool1/smscpool1/tmscpool1/rmscpool1.",
              meta: ["Encoding: Bech32m (BIP-350)", "Codec: mastercoin-wire::unified_addr"]
            },
            {
              tag: "Version Byte",
              title: "Fixed Versioned Payload (Not ZIP-316 TLV)",
              desc: "Version 0x00 encodes a 33-byte pool-less Plonky3 STARK receiver; version 0x01 encodes a 66-byte STARK + hash-only MCQR receiver. Max length is 128 chars.",
              meta: ["v0: 33 B (63-64 chars)", "v1: 66 B (116-117 chars)"]
            },
            {
              tag: "pk_hash(32B)",
              title: "Pool-less Plonky3 STARK Receiver",
              desc: "32-byte receiver hash for pool-less Plonky3 STARK private transfers (hash-based PQ soundness; active on Signet #751, parked on mainnet behind #306).",
              meta: ["Offset: bytes 1..33", "Crate: mastercoin-stark"]
            },
            {
              tag: "v1 MCQR (33B)",
              title: "Hash-Only Post-Quantum Recovery Root",
              desc: "Optional v1 extension binding a 1-byte mcqr_scheme tag and 32-byte mcqr_pq_root hash-only recovery commitment.",
              meta: ["Offset: bytes 33..66", "Spec: UNIFIED-MSC1-ADDRESS-SPEC.md"]
            }
          ]
        },
        opret: {
          label: "CLASS C OP_RETURN SIMPLE SEND (20-BYTE CANONICAL WIRE PACKET)",
          segments: [
            "6a14 ",
            "6f6d6e69 ",
            "0000 0000 ",
            "00000001 0000000005f5e100"
          ],
          slices: [
            {
              tag: "6a 14",
              title: "OP_RETURN + 20-Byte Push",
              desc: "Provably unspendable Bitcoin output that adds zero bytes to Bitcoin's UTXO set and relays cleanly across standard Bitcoin Core nodes.",
              meta: ["Relay cap: 83 B standard", "UTXO bloat: 0 bytes"]
            },
            {
              tag: "6f6d6e69",
              title: "\"omni\" Protocol Marker (4 Bytes)",
              desc: "Canonical ASCII marker preserved for 100% Omni Core v0.12.0.1 consensus parity across every historical mainnet block since 2013.",
              meta: ["ASCII: o m n i", "Consensus: Unchanged"]
            },
            {
              tag: "0000 0000",
              title: "Version 0 · Type 0 (Simple Send)",
              desc: "Big-endian uint16 version + uint16 type. Version 1 adds a 4-byte window_blocks field for one-off reversible sends.",
              meta: ["Version: 0 (v1 reversible)", "Type: 0 (Simple Send)"]
            },
            {
              tag: "00000001 · 1.0 MSC",
              title: "Property #1 (MSC) · 100,000,000 Willets",
              desc: "Divisible assets use 8 decimal places (willets). Recipient is the highest-vout spendable output (skipping Exodus).",
              meta: ["Property: #1 (MSC)", "Amount: 1.00000000 MSC"]
            }
          ]
        },
        pq: {
          label: "CRYPTOGRAPHY LAYERS (PQ SOUNDNESS VS. PQ ENCRYPTION VS. CLASSICAL)",
          segments: [
            "Plonky3 STARK (PQ proofs)  ·  ",
            "ML-KEM-768+X25519 (M2 enc only)  ·  ",
            "QSB #981,797 (bits80)  ·  ",
            "force_exit (ECDSA)"
          ],
          slices: [
            {
              tag: "Plonky3 STARK",
              title: "Hash-Only Zero-Knowledge Proofs (PQ Soundness)",
              desc: "Private transfer validity and authorization rely solely on hash functions—no trusted setup and no discrete-log curve assumptions (Signet #751 live; mainnet parked behind #306).",
              meta: ["Assumption: Hash-only PQ", "Crate: mastercoin-stark"]
            },
            {
              tag: "ML-KEM-768 + X25519",
              title: "M2 Pool: PQ Note Encryption Only",
              desc: "mastercoin-shielded M2 uses hybrid ML-KEM-768 + X25519 strictly for note/memo confidentiality (pq_kem.rs). Its Bulletproofs, Triptych, and asset-surjection validity proofs remain classical secp256k1.",
              meta: ["Soundness: Classical secp256k1", "Crate: mastercoin-shielded"]
            },
            {
              tag: "QSB Vaults",
              title: "BTC-Only PQSB-SegWit Spend (#65)",
              desc: "Mainnet block 981,797 (bits80: ~80-bit classical / ~40-bit Grover in-flight, 153.29-bit at rest; 33 ECDSA checks binding 105 HASH160 commitments, 0 OP_RETURN). Signet rehearsal56: block 336,864.",
              meta: ["Mainnet: Block 981,797", "Crate: mastercoin-pqsb"]
            },
            {
              tag: "Native BTC Exit",
              title: "Classical P2WSH Today (PR #1204 Proposed)",
              desc: "force_exit.rs builds classical secp256k1 P2WSH witness scripts (OP_CHECKSIGVERIFY, 2-of-3 OP_CHECKMULTISIG, OP_CHECKSIG, OP_SHA256) today. An opt-in hybrid QSB escape leaf is proposed in PR #1204.",
              meta: ["Today: Classical ECDSA", "Proposed: PR #1204"]
            }
          ]
        },
        safety: {
          label: "PHASE 3 PROTOCOL-LEVEL CUSTODY SAFETY (A12 DECIDED WIRE PACKETS)",
          segments: [
            "0000 000a 01 00000090 00  |  ",
            "0000 000b 02 <21B|33B addr>  |  ",
            "0000 000c <pid> <cap> <win> <delay>  |  ",
            "0000 000e <pid>"
          ],
          slices: [
            {
              tag: "Type 10 · 10 B",
              title: "Savings Mark (spec-only; not in rules.h)",
              desc: "Binds an address to a block reversal window (6–12,960 blocks) and optional cold guardian. Tightening is immediate; loosening requires max(W_old, 144) blocks.",
              meta: ["Size: 10 bytes fixed", "Spec: design/REVERSIBLE-SENDS.md"]
            },
            {
              tag: "Type 11 · 26–38 B",
              title: "Guardian Clawback, Early Finalize & Sweep",
              desc: "Subaction 1 returns a pending send to sender; Subaction 2 sweeps all non-frozen fungible balances to a recovery address and retires the compromised key.",
              meta: ["Bypasses rate limit on sweep", "Skips NFTs in v1"]
            },
            {
              tag: "Type 12 · 24 B",
              title: "Rate-Limit Mark (spec-only; not in rules.h)",
              desc: "Caps cumulative outbound spend per (address, property) over a rolling window (H - W, H] with an owner-chosen removal delay (144–4,320 blocks).",
              meta: ["Size: 24 bytes fixed", "Spec: design/RATE-LIMITED-ADDRESSES.md"]
            },
            {
              tag: "Type 14 · 8 B",
              title: "Delayed Rate-Limit Removal",
              desc: "Schedules removal after the mark's removal_delay. First-announcement-wins prevents clock-reset races; re-affirming Type 12 cancels immediately.",
              meta: ["Size: 8 bytes fixed", "Mainnet gate: NEVER_ACTIVATED_BLOCK"]
            }
          ]
        }
      };

      let activeMode = "live";
      let activeSlice = 0;

      function renderInspector() {
        const cfg = INSPECT[activeMode];
        const cur = cfg.slices[activeSlice] || cfg.slices[0];
        const hlSeg = typeof cur.segIdx === "number" ? cur.segIdx : activeSlice;

        const wireEl = document.getElementById("insp-wire");
        wireEl.textContent = "";
        const labelEl = document.createElement("span");
        labelEl.className = "wire-label";
        labelEl.textContent = cfg.label;
        wireEl.appendChild(labelEl);
        cfg.segments.forEach(function (seg, i) {
          if (i === hlSeg) {
            const hl = document.createElement("span");
            hl.className = "wire-hl";
            hl.textContent = seg;
            wireEl.appendChild(hl);
          } else {
            wireEl.appendChild(document.createTextNode(seg));
          }
        });

        const sliceWrap = document.getElementById("insp-slices");
        sliceWrap.textContent = "";
        cfg.slices.forEach(function (s, idx) {
          const b = document.createElement("button");
          b.type = "button";
          b.className = "slice-chip";
          b.textContent = s.tag;
          b.setAttribute("aria-pressed", idx === activeSlice ? "true" : "false");
          b.addEventListener("click", function () {
            activeSlice = idx;
            renderInspector();
          });
          sliceWrap.appendChild(b);
        });

        const detailEl = document.getElementById("insp-detail");
        detailEl.textContent = "";
        const titleEl = document.createElement("strong");
        titleEl.textContent = cur.title;
        detailEl.appendChild(titleEl);
        const descEl = document.createElement("span");
        descEl.textContent = cur.desc;
        detailEl.appendChild(descEl);
        const metaRow = document.createElement("div");
        metaRow.className = "slice-meta";
        cur.meta.forEach(function (m) {
          const tag = document.createElement("span");
          tag.textContent = m;
          metaRow.appendChild(tag);
        });
        detailEl.appendChild(metaRow);
        if (cur.txid) {
          const link = document.createElement("a");
          link.className = "insp-verify-link";
          link.href = "https://signet.mastercoin.org/?q=" + encodeURIComponent(cur.txid);
          link.textContent = "Inspect live proof on Signet →";
          detailEl.appendChild(link);
        }
        try {
          window.dispatchEvent(new CustomEvent("mc:inspector-change", {
            detail: {
              mode: activeMode,
              sliceIndex: activeSlice,
              tag: cur.tag || "",
              title: cur.title || "",
              meta: Array.isArray(cur.meta) ? cur.meta : [],
              txid: cur.txid || ""
            }
          }));
        } catch (e) {}
      }

      document.querySelectorAll(".inspector-head [role='tab']").forEach(function (tab) {
        tab.addEventListener("click", function () {
          document.querySelectorAll(".inspector-head [role='tab']").forEach(function (t) {
            t.setAttribute("aria-selected", "false");
          });
          tab.setAttribute("aria-selected", "true");
          activeMode = tab.getAttribute("data-mode");
          activeSlice = 0;

      renderInspector();
        });
      });

      /* Fee & Dust Model grounded in DUST-MULTIPLIER-AND-FEE-FRICTION.md & mastercoin-wire::dust */
      const TX_MODELS = {
        p2wpkh: {
          vsize: 172,
          dust3: 882,
          dust1: 294,
          note: "Native SegWit P2WPKH Class C Simple Send (172 vB). Dust lockup drops 67% under Phase 3 1x review (882 -> 294 sat) and stays spendable by the recipient."
        },
        p2tr: {
          vsize: 154,
          dust3: 990,
          dust1: 330,
          note: "Taproot P2TR keypath Class C Simple Send (154 vB)—smallest single-recipient L1 transfer footprint, gated behind WITNESS_V1_BLOCK."
        },
        p2pkh: {
          vsize: 226,
          dust3: 1638,
          dust1: 546,
          note: "Legacy P2PKH Class C Simple Send (226 vB)—active on Bitcoin mainnet today with 100% Omni Core v0.12.0.1 consensus compatibility."
        },
        stm: {
          vsize: 58,
          dust3: 882,
          dust1: 294,
          note: "Type 7 SendToMany (7 P2WPKH recipients amortized: ~408 vB total = ~58 vB/recipient). Cuts per-recipient Bitcoin blockspace by ~66%."
        }
      };

      let activeTx = "p2wpkh";
      const slider = document.getElementById("feerate-slider");

      function renderCalc() {
        const rate = Number(slider.value);
        const m = TX_MODELS[activeTx];
        const fee = m.vsize * rate;
        document.getElementById("feerate-out").textContent = rate + " sat/vB";
        document.getElementById("m-vsize").textContent = (activeTx === "stm" ? "~" : "") + m.vsize + " vB";
        document.getElementById("m-fee").textContent = fee.toLocaleString() + " sat";
        document.getElementById("m-dust3").textContent = m.dust3.toLocaleString() + " sat";
        document.getElementById("m-dust1").textContent = m.dust1.toLocaleString() + " sat";
        document.getElementById("calc-note").textContent = m.note;
      }

      slider.addEventListener("input", renderCalc);
      document.querySelectorAll(".mode-pills button").forEach(function (btn) {
        btn.addEventListener("click", function () {
          document.querySelectorAll(".mode-pills button").forEach(function (b) {
            b.setAttribute("aria-pressed", "false");
          });
          btn.setAttribute("aria-pressed", "true");
          activeTx = btn.getAttribute("data-tx");
          renderCalc();
        });
      });

      const ARCH = {
        l1: {
          title: "Bitcoin Core L1 Consensus & Pure-Rust Indexer",
          desc: "L1 consensus remains C++ inside mastercoind for strict byte-for-byte replay parity with Omni Core v0.12.0.1. Alongside it, mastercoin-indexer provides a deterministic pure-std Rust state machine with MSCSNAP snapshots and reorg rollback.",
          bullets: [
            "Simple Send, Send All, SendToMany (Type 7), Managed & Crowdsale Properties, NFTs, DEx, and MetaDEx.",
            "Deterministic SHA-256 consensus state hashes and verified snapshot bootstrap design (#425).",
            "Bitcoin Core 24.1 on main; CMake-based Core 32.1 port under active CI verification."
          ],
          rows: [
            ["Consensus Core", "<code>src/omnicore/</code> (C++17 default; <code>--enable-c++20</code> opt-in; v0.12.0.1 parity)"],
            ["Wire Codec", "<code>mastercoin-wire</code> (pure-std, zero deps)"],
            ["Rust Indexer", "<code>mastercoin-indexer</code> (reorg-safe, JSON-RPC)"],
            ["TX Builder", "<code>mastercoin-tx</code> (offline Class C + quantum hygiene)"]
          ]
        },
        pq: {
          title: "Unified msc1 Privacy & Post-Quantum Layers",
          desc: "Built for multi-decade asset longevity: combine transparent Bitcoin liquidity with hash-based Plonky3 STARK proofs (PQ soundness) and hybrid ML-KEM-768 + X25519 note encryption (M2 pool).",
          bullets: [
            "Fixed versioned Bech32m addresses (msc1 / smsc1 v0/v1); pool prototypes evicted to mscpool1 / smscpool1.",
            "Plonky3 STARK private transfer prover + mastercoin-batcher relay + browser WASM view (hash-based PQ soundness).",
            "mastercoin-shielded M2 uses ML-KEM-768 + X25519 for note encryption only alongside classical secp256k1 proofs."
          ],
          rows: [
            ["Unified Codec", "<code>mastercoin-wire::unified_addr</code> (v0/v1 fixed layout)"],
            ["STARK Prover", "<code>mastercoin-stark</code> + <code>mastercoin-private-sender</code> (PQ proofs)"],
            ["Shielded Pool", "<code>mastercoin-shielded</code> (PQ encryption; classical secp256k1 proofs)"],
            ["Native BTC Exit", "<code>force_exit.rs</code> (classical ECDSA; hybrid QSB escape in PR #1204)"]
          ]
        },
        safety: {
          title: "Protocol-Level Custody Safety (Phase 3 Designs)",
          desc: "Hardware wallets protect keys at rest; Mastercoin's whitepaper safety specifications protect funds even after a hot key is stolen. Wire codecs exist in mastercoin-wire; L1 consensus enforcement is spec-only today.",
          bullets: [
            "Savings Addresses (Types 10, 11, 0 v1): hold outbound sends in SAVINGS_RESERVE for W blocks; cold guardian can claw back or sweep.",
            "Rate-Limited Addresses (Types 12, 14): rolling-window (H-W, H] outflow cap per property with delayed loosening/removal.",
            "No FEATURE_SAVINGS / FEATURE_RATELIMIT gates exist in src/omnicore/rules.h yet."
          ],
          rows: [
            ["Savings Spec", "<code>doc/mastercoin/design/REVERSIBLE-SENDS.md</code> (spec-only)"],
            ["Rate Limits Spec", "<code>doc/mastercoin/design/RATE-LIMITED-ADDRESSES.md</code> (spec-only)"],
            ["Wire Codecs", "<code>mastercoin-wire::payload</code> (Types 10/11/12/14/0v1)"],
            ["Dust & Fees", "<code>design/DUST-MULTIPLIER-AND-FEE-FRICTION.md</code>"]
          ]
        },
        commerce: {
          title: "Pegged Currencies, Trustless Swaps & Non-Custodial Commerce",
          desc: "Issue 1:1 in-kind mBTC or 120%-bonded mUSD with deterministic solvency math, swap atomically across chains without custodians, and settle disputes via 2-of-3 BIP-67 escrow.",
          bullets: [
            "Phase A mBTC (zero oracles) + Phase B mUSD (3-of-5 oracle heartbeats, dilution tripwire, pro-rata failure rule).",
            "Cross-curve 128-round secp256k1 <-> ed25519 DLEQ atomic swaps for BTC/MSC <-> XMR, EVM, Solana, and Lightning.",
            "Gasless fee sponsorship (mastercoin-sponsor) so end-users can transact without managing BTC UTXOs."
          ],
          rows: [
            ["Peg Oracle", "<code>mastercoin-peg-oracle</code> (mBTC/mUSD regtest E2E)"],
            ["Atomic Swaps", "<code>mastercoin-swap</code> (BIP-340 adaptors + DLEQ)"],
            ["BitVM Bridge", "<code>mastercoin-bitvm-watcher</code> (1-of-N challenger)"],
            ["Escrow & Sponsor", "<code>mastercoin-escrow</code> + <code>mastercoin-sponsor</code>"]
          ]
        }
      };

      function appendCodeText(parent, text) {
        const parts = String(text || "").split(/(<code>[^<]*<\/code>)/g);
        parts.forEach(function (part) {
          const m = part.match(/^<code>([\s\S]*)<\/code>$/);
          if (m) {
            const c = document.createElement("code");
            c.textContent = m[1];
            parent.appendChild(c);
          } else if (part) {
            parent.appendChild(document.createTextNode(part));
          }
        });
      }

      function syncArchDiagram(key) {
        const svgNodes = document.querySelectorAll(".arch-diagram [data-arch-target]");
        svgNodes.forEach(function (node) {
          const targets = (node.getAttribute("data-arch-target") || "").split(/\s+/);
          const isMatch = targets.indexOf(key) !== -1;
          node.classList.toggle("is-active", isMatch);
          if (node.getAttribute("role") === "button") {
            node.setAttribute("aria-pressed", isMatch ? "true" : "false");
          }
        });
      }

      function renderArch(key) {
        const d = ARCH[key] || ARCH.l1;
        const panel = document.getElementById("arch-panel");
        if (!panel) return;
        panel.textContent = "";

        const copy = document.createElement("div");
        copy.className = "arch-copy";
        const h3 = document.createElement("h3");
        h3.textContent = d.title;
        copy.appendChild(h3);
        const p = document.createElement("p");
        p.textContent = d.desc;
        copy.appendChild(p);
        const ul = document.createElement("ul");
        ul.className = "arch-list";
        d.bullets.forEach(function (b) {
          const li = document.createElement("li");
          li.textContent = b;
          ul.appendChild(li);
        });
        copy.appendChild(ul);
        panel.appendChild(copy);

        const wrap = document.createElement("div");
        wrap.className = "table-scroll";
        const table = document.createElement("table");
        table.className = "spec-table";
        const thead = document.createElement("thead");
        const hr = document.createElement("tr");
        ["Component", "Implementation / Spec"].forEach(function (col) {
          const th = document.createElement("th");
          th.textContent = col;
          hr.appendChild(th);
        });
        thead.appendChild(hr);
        table.appendChild(thead);

        const tbody = document.createElement("tbody");
        d.rows.forEach(function (r) {
          const tr = document.createElement("tr");
          const td1 = document.createElement("td");
          td1.textContent = r[0];
          const td2 = document.createElement("td");
          appendCodeText(td2, r[1]);
          tr.appendChild(td1);
          tr.appendChild(td2);
          tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        wrap.appendChild(table);
        panel.appendChild(wrap);
        syncArchDiagram(key);
      }

      function selectArch(key) {
        if (!ARCH[key]) return;
        document.querySelectorAll(".arch-tabs [role='tab']").forEach(function (t) {
          t.setAttribute("aria-selected", t.getAttribute("data-arch") === key ? "true" : "false");
        });
        renderArch(key);
      }

      document.querySelectorAll(".arch-tabs [role='tab']").forEach(function (tab) {
        tab.addEventListener("click", function () {
          selectArch(tab.getAttribute("data-arch"));
        });
      });

      document.querySelectorAll(".arch-diagram [data-arch-target][role='button']").forEach(function (node) {
        function pick() {
          const first = (node.getAttribute("data-arch-target") || "").trim().split(/\s+/)[0];
          if (first) selectArch(first);
        }
        node.addEventListener("click", pick);
        node.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            pick();
          }
        });
      });

      const QS = {
        signet: {
          code: [
            "# Verify live Signet PQ transfers, QSB spends, and XMR atomic swaps (2 minutes)",
            "git clone https://github.com/mastercoin-MSC/mastercoin-core.git",
            "cd mastercoin-core",
            "python3 contrib/mastercoin/tools/verify_milestones.py",
            "python3 contrib/mastercoin/tools/signet_pq_try_it.py"
          ].join("\n"),
          note: "Zero local blockchain sync required. Verifies live cryptographic proofs against public Signet and Bitcoin mainnet block 981,797."
        },
        rust: {
          code: [
            "# Build & test the 27-crate Rust workspace (release mode runs big-int crypto in ~2s)",
            "cargo test --release --manifest-path rust/Cargo.toml",
            "",
            "# Audit codebase cohesion & crates.io boundary split",
            "python3 contrib/mastercoin/tools/audit_codebase_cohesion.py"
          ].join("\n"),
          note: "13 pure-std crates compile with zero external crates.io dependencies (7 inherit RustCrypto custody deps via mastercoin-shielded; 7 are in the Plonky3 STARK boundary)."
        },
        regtest: {
          code: [
            "# Full non-custodial stack: omnicored + proxy + issuer + tx + sponsor + indexer",
            "cargo build --release --manifest-path rust/Cargo.toml \\",
            "  --bin mastercoin-proxy --bin mastercoin-tx \\",
            "  --bin mastercoin-issuer --bin mastercoin-sponsor --bin mastercoin-indexer",
            "python3 contrib/mastercoin/tools/regtest_rust_e2e.py"
          ].join("\n"),
          note: "Exercises live issuance, gasless sponsorship, MetaDEx swap settlement, and indexer state-hash verification in ~10 seconds."
        },
        node: {
          code: [
            "# Build Mastercoin Core (Bitcoin Core 24.1 + Omni v0.12.0.1 consensus)",
            "./autogen.sh && ./configure",
            "make -j\"$(nproc)\"",
            "src/test/test_omnicore --report_level=short",
            "./src/mastercoind -daemon"
          ].join("\n"),
          note: "Provides mastercoind, mastercoin-cli, and mastercoin-qt alongside omnicored/omnicore-cli compatibility aliases."
        }
      };

      let activeQs = "signet";
      function renderQs() {
        document.getElementById("qs-code").textContent = QS[activeQs].code;
        document.getElementById("qs-note").textContent = QS[activeQs].note;
      }

      document.querySelectorAll(".qs-tabs [role='tab']").forEach(function (tab) {
        tab.addEventListener("click", function () {
          document.querySelectorAll(".qs-tabs [role='tab']").forEach(function (t) {
            t.setAttribute("aria-selected", "false");
          });
          tab.setAttribute("aria-selected", "true");
          activeQs = tab.getAttribute("data-qs");
          renderQs();
        });
      });

      document.getElementById("btn-copy").addEventListener("click", function () {
        const btn = this;
        const text = QS[activeQs].code;
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(function () {
            btn.textContent = "Copied";
            setTimeout(function () { btn.textContent = "Copy snippet"; }, 1600);
          });
        }
      });

      renderInspector();
      renderCalc();
      renderArch("l1");
      renderQs();

      const hbDot = document.getElementById("hb-dot");
      const hbLabel = document.getElementById("hb-label");
      const hbTip = document.getElementById("hb-tip");
      const hbMcpt = document.getElementById("hb-mcpt");
      const hbSupply = document.getElementById("hb-supply");
      if (hbLabel && hbTip && hbMcpt) {
        fetch("https://signet-api.mastercoin.org/summary", { cache: "no-store" })
          .then(function (r) {
            if (!r.ok) throw new Error("HTTP " + r.status);
            return r.json();
          })
          .then(function (d) {
            const mc = d.mastercoin_core || {};
            const sp = d.shielded_pool || {};
            const synced = mc.available && (mc.synced || (mc.blocks_behind_tip || 0) <= 0);
            if (hbDot) hbDot.classList.toggle("hb-dot-warn", !synced);
            hbLabel.textContent = synced ? "Public Signet live" : "Public Signet syncing";
            hbTip.textContent = typeof d.tip_height === "number" ? d.tip_height.toLocaleString("en-US") : "—";
            hbMcpt.textContent = typeof sp.applied_total === "number" ? sp.applied_total.toLocaleString("en-US") : "—";
            if (hbSupply) {
              hbSupply.textContent = ((sp.shielded_supply_by_property || {})["1"] || "0") + " MSC";
            }
            try {
              window.dispatchEvent(new CustomEvent("mc:signet-tip", {
                detail: {
                  tipHeight: d.tip_height,
                  mcptTotal: sp.applied_total
                }
              }));
            } catch (e) {}

            const f = d.featured || {};
            const sh = Array.isArray(f.shielded) ? f.shielded : [];
            const qsb = Array.isArray(f.qsb) ? f.qsb : [];
            const musd = Array.isArray(f.musd) ? f.musd : [];
            const picked = [];
            if (sh[0] && sh[0].txid) picked.push({ tag: "Shield 0.10 MSC", title: sh[0].label || "MCPT Shield", desc: "Verified by Mastercoin Core #767 consensus log on public Bitcoin Signet. Zero trusted setup.", meta: ["Block " + (sh[0].block ? sh[0].block.toLocaleString("en-US") : "—"), "Mode: MCPT Shield"], txid: sh[0].txid });
            if (sh[1] && sh[1].txid) picked.push({ tag: "Private Transfer", title: sh[1].label || "MCPT Private Transfer", desc: "Hash-only Plonky3 STARK spend hiding sender, receiver, and note linkage inside the Signet shielded pool.", meta: ["Block " + (sh[1].block ? sh[1].block.toLocaleString("en-US") : "—"), "Mode: MCPT Private Transfer"], txid: sh[1].txid });
            if (qsb[0] && qsb[0].txid) picked.push({ tag: "PQSB-SegWit", title: qsb[0].label || "PQSB-SegWit Spend", desc: "Post-quantum hash-based P2SH-P2WSH spend verified on unmodified public Bitcoin Signet consensus rules.", meta: ["Block " + (qsb[0].block ? qsb[0].block.toLocaleString("en-US") : "—"), "Script: P2SH-P2WSH"], txid: qsb[0].txid });
            const por = musd.find(function (x) { return x && /MCPR1|Reserve/i.test(x.label || ""); }) || musd[0];
            if (por && por.txid) picked.push({ tag: "MCPR1 PoR", title: por.label || "MCPR1 Proof-of-Reserve", desc: "Anchored Proof-of-Reserve commitment backing Mastercoin USD (mUSD) managed property on public Signet.", meta: ["Block " + (por.block ? por.block.toLocaleString("en-US") : "—"), "Protocol: MCPR1"], txid: por.txid });
            if (picked.length > 0) {
              const segs = [];
              const slices = [];
              picked.forEach(function (item, idx) {
                if (idx > 0) segs.push("  ");
                const segIdx = segs.length;
                segs.push(item.txid.slice(0, 8) + "…" + item.txid.slice(-4));
                slices.push({ segIdx: segIdx, tag: item.tag, title: item.title, desc: item.desc, meta: item.meta, txid: item.txid });
              });
              INSPECT.live = {
                label: "LIVE PUBLIC SIGNET · TIP #" + (typeof d.tip_height === "number" ? d.tip_height.toLocaleString("en-US") : "—"),
                segments: segs,
                slices: slices
              };
              if (activeMode === "live") {
                if (activeSlice >= slices.length) activeSlice = 0;
                renderInspector();
              }
            }
          })
          .catch(function () {
            if (hbDot) hbDot.classList.add("hb-dot-warn");
            hbLabel.textContent = "Signet verifier";
          });
      }

      /* Live project heartbeat & QA Swarm hook strip on homepage */
      const hpStatus = document.getElementById("hb-swarm-status");
      const hpMerged = document.getElementById("hb-merged-24h");
      const hpReady = document.getElementById("hb-ready-prs");
      const hpQuick = document.getElementById("hb-quick-qa");
      const hpChips = document.getElementById("hb-recent-merges");
      if (hpMerged && hpReady && hpQuick && hpChips) {
        const FALLBACK_MERGES = [
          { number: 1238, title: "ci: Commerce & Wallet Node tests" },
          { number: 1243, title: "fix(desktop): harden swap bridge" },
          { number: 1264, title: "web: sapphire mesh & proof stage" }
        ];
        function renderMergeChips(list) {
          hpChips.textContent = "";
          list.slice(0, 3).forEach(function (pr) {
            const a = document.createElement("a");
            a.className = "hb-merge-chip";
            a.href = "https://github.com/mastercoin-MSC/mastercoin-core/pull/" + pr.number;
            a.target = "_blank";
            a.rel = "noopener";
            const num = document.createElement("span");
            num.className = "hb-merge-num";
            num.textContent = "#" + pr.number;
            a.appendChild(num);
            const raw = String(pr.title || "").trim();
            const shortTitle = raw.length > 36 ? raw.slice(0, 35) + "…" : raw;
            a.appendChild(document.createTextNode(" " + shortTitle));
            hpChips.appendChild(a);
          });
        }
        renderMergeChips(FALLBACK_MERGES);

        Promise.all([
          fetch("https://api.github.com/repos/mastercoin-MSC/mastercoin-core/pulls?state=open&per_page=100", { cache: "no-store" }),
          fetch("https://api.github.com/repos/mastercoin-MSC/mastercoin-core/pulls?state=closed&sort=updated&direction=desc&per_page=30", { cache: "no-store" })
        ])
          .then(function (resps) {
            if (!resps[0].ok || !resps[1].ok) throw new Error("GitHub API status");
            return Promise.all([resps[0].json(), resps[1].json()]);
          })
          .then(function (data) {
            const openPrs = Array.isArray(data[0]) ? data[0] : [];
            const closedPrs = Array.isArray(data[1]) ? data[1] : [];
            const readyPrs = openPrs.filter(function (p) { return !p.draft; });
            const quickPrs = readyPrs.filter(function (p) {
              return Array.isArray(p.labels) && p.labels.some(function (l) { return l && l.name === "2-min-qa"; });
            });
            const cutoff = Date.now() - 24 * 60 * 60 * 1000;
            const merged = closedPrs
              .filter(function (p) { return Boolean(p.merged_at); })
              .sort(function (a, b) { return Date.parse(b.merged_at) - Date.parse(a.merged_at); });
            const merged24 = merged.filter(function (p) { return Date.parse(p.merged_at) >= cutoff; });

            hpReady.textContent = (openPrs.length >= 100 ? readyPrs.length + "+" : String(readyPrs.length));
            hpQuick.textContent = String(quickPrs.length);
            hpMerged.textContent = String(merged24.length);
            if (merged.length > 0) renderMergeChips(merged);
            if (hpStatus) {
              hpStatus.textContent = "Live GitHub pulse";
              hpStatus.classList.add("is-live");
            }
          })
          .catch(function () {
            if (hpStatus) hpStatus.textContent = "Snapshot · open Swarm for live";
          });
      }
    })();