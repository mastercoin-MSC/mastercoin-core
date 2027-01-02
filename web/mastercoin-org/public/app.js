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
          label: "UNIFIED BECH32M ADDRESS (ZIP-316 STYLE TLV RECEIVERS)",
          segments: [
            "msc1",
            "q9k4x7v2p0n8e5t6r3y2u8w4c7a9s1",
            "d2f3g4h5j6k7l8m9n0p2",
            "q3r4s5t6u7v8w9x0y1z2"
          ],
          slices: [
            {
              tag: "HRP: msc1",
              title: "Network-Scoped Bech32m Prefix",
              desc: "Mainnet uses msc1, Signet uses smsc1, Testnet uses tmsc1. Checksum validation prevents cross-network mis-sends before signing.",
              meta: ["Encoding: Bech32m (BIP-350)", "Spec: UNIFIED-MSC1-ADDRESS-SPEC.md"]
            },
            {
              tag: "TLV 0x01 · Shielded PQ",
              title: "Hybrid ML-KEM-768 + X25519 Shielded Receiver",
              desc: "Preferred private receiver for Plonky3 STARK shielded transfers. Notes are encrypted under both classical X25519 and post-quantum ML-KEM-768.",
              meta: ["KEM: ML-KEM-768 + X25519", "Proof: Hash-only Plonky3 STARK"]
            },
            {
              tag: "TLV 0x02 · L1 Bitcoin",
              title: "Transparent Bitcoin / Omni Fallback Receiver",
              desc: "Lets legacy L1 Bitcoin or Omni senders pay directly on-chain while modern wallets automatically upgrade to shielded transfers.",
              meta: ["Compat: P2PKH / P2WPKH / P2TR", "Zero wallet fragmentation"]
            },
            {
              tag: "TLV 0x03 · Stealth Msg",
              title: "MSCM1 Encrypted Commerce & Invoice Endpoint",
              desc: "Carries wallet-key-native hybrid-PQ messaging metadata for private invoices, escrow handshakes, and zero-leakage receipts.",
              meta: ["Protocol: MSCM1", "Zero cleartext metadata"]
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
          label: "POST-QUANTUM CRYPTOGRAPHY STACK (HASH-ONLY & HYBRID DEFENSE)",
          segments: [
            "Plonky3 STARK  ·  ",
            "SHA-256 Bonsai (40B / 7,812B)  ·  ",
            "ML-KEM-768 + X25519  ·  ",
            "QSB Mainnet #981,797"
          ],
          slices: [
            {
              tag: "Plonky3 STARK",
              title: "Hash-Only Zero-Knowledge Proofs",
              desc: "Private transfer validity relies solely on collision-resistant hash functions—no trusted setup ceremony and no discrete-log curve assumptions.",
              meta: ["Assumption: Hash-only", "Crate: mastercoin-stark"]
            },
            {
              tag: "SHA-256 Bonsai",
              title: "Stateless Hypertree-Pruned PQ Signatures",
              desc: "ZIP 274-aligned pure-std SHA-256/HMAC-SHA256 stateless signer with 40-byte public keys, 7,812-byte signatures, and Hqk hardware-wallet split-proving.",
              meta: ["PK: 40 B · Sig: 7,812 B", "Module: mastercoin-wire::bonsai_sig"]
            },
            {
              tag: "ML-KEM-768 + X25519",
              title: "Hybrid Post-Quantum Note Encryption",
              desc: "Defends shielded note confidentiality against harvest-now-decrypt-later adversaries while keeping classical X25519 defense-in-depth.",
              meta: ["Envelope: v3 Hybrid PQ", "Crate: mastercoin-shielded"]
            },
            {
              tag: "QSB Vaults",
              title: "Quantum-Safe Bitcoin L1 Spend Authorization",
              desc: "Bare-script hash-preimage authorization proven live on Bitcoin mainnet at block 981,797—no Bitcoin soft fork required.",
              meta: ["Mainnet Proof: Block 981,797", "Crate: mastercoin-pqsb"]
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
              title: "Savings Mark (FEATURE_SAVINGS = 23)",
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
              title: "Rate-Limit Mark (FEATURE_RATELIMIT = 24)",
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
            ["Consensus Core", "<code>src/omnicore/</code> (C++20, v0.12.0.1 parity)"],
            ["Wire Codec", "<code>mastercoin-wire</code> (pure-std, zero deps)"],
            ["Rust Indexer", "<code>mastercoin-indexer</code> (reorg-safe, JSON-RPC)"],
            ["TX Builder", "<code>mastercoin-tx</code> (offline Class C + quantum hygiene)"]
          ]
        },
        pq: {
          title: "Unified msc1 Privacy & Hash-Only Post-Quantum Stack",
          desc: "Built for multi-decade asset longevity: combine transparent Bitcoin liquidity with private Plonky3 STARK transfers, ML-KEM-768 encryption, and stateless SHA-256 Bonsai signatures.",
          bullets: [
            "Single Bech32m address (msc1 / smsc1) eliminates address-type confusion for users and wallets.",
            "Plonky3 STARK private transfer prover + mastercoin-batcher relay + browser WASM view.",
            "MCQR L1 emergency hash-only recovery registry anchored in AnyData payloads."
          ],
          rows: [
            ["Unified Codec", "<code>mastercoin-wire::unified_addr</code>"],
            ["STARK Prover", "<code>mastercoin-stark</code> + <code>mastercoin-private-sender</code>"],
            ["Shielded Pool", "<code>mastercoin-shielded</code> (ML-KEM-768 + X25519)"],
            ["Stateless PQ Sig", "<code>mastercoin-wire::bonsai_sig</code> (ZIP 274 layout)"]
          ]
        },
        safety: {
          title: "Protocol-Level Custody Safety (Phase 3)",
          desc: "Hardware wallets protect keys at rest; Mastercoin's whitepaper safety primitives protect funds even after a hot key is stolen, enforced deterministically at the protocol layer.",
          bullets: [
            "Savings Addresses (Types 10, 11, 0 v1): hold outbound sends in SAVINGS_RESERVE for W blocks; cold guardian can claw back or sweep.",
            "Rate-Limited Addresses (Types 12, 14): rolling-window (H-W, H] outflow cap per property with delayed loosening/removal.",
            "All L1 consensus gates stay at NEVER_ACTIVATED_BLOCK on mainnet until full replay and explicit governance activation."
          ],
          rows: [
            ["Savings Engine", "<code>mastercoin-indexer::savings</code> (FEATURE_SAVINGS = 23)"],
            ["Rate Limits", "<code>mastercoin-indexer::rate_limit</code> (FEATURE_RATELIMIT = 24)"],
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

      function renderArch(key) {
        const d = ARCH[key];
        const rowsHtml = d.rows.map(function (r) {
          return "<tr><td>" + r[0] + "</td><td>" + r[1] + "</td></tr>";
        }).join("");
        document.getElementById("arch-panel").innerHTML =
          '<div class="arch-copy">' +
            "<h3>" + d.title + "</h3>" +
            "<p>" + d.desc + "</p>" +
            '<ul class="arch-list">' + d.bullets.map(function (b) { return "<li>" + b + "</li>"; }).join("") + "</ul>" +
          "</div>" +
          '<div class="table-scroll"><table class="spec-table"><thead><tr><th>Component</th><th>Implementation / Spec</th></tr></thead><tbody>' +
            rowsHtml +
          "</tbody></table></div>";
      }

      document.querySelectorAll(".arch-tabs [role='tab']").forEach(function (tab) {
        tab.addEventListener("click", function () {
          document.querySelectorAll(".arch-tabs [role='tab']").forEach(function (t) {
            t.setAttribute("aria-selected", "false");
          });
          tab.setAttribute("aria-selected", "true");
          renderArch(tab.getAttribute("data-arch"));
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
            "# Build & test the pure-std Rust workspace (release mode runs big-int crypto in ~2s)",
            "cargo test --release --manifest-path rust/Cargo.toml",
            "",
            "# Audit codebase cohesion & zero-crates.io boundary",
            "python3 contrib/mastercoin/tools/audit_codebase_cohesion.py"
          ].join("\n"),
          note: "20 core crates compile with zero external crates.io dependencies for reproducible offline and air-gapped builds."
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
    })();