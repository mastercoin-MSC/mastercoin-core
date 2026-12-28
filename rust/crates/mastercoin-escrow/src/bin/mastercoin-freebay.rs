//! `mastercoin-freebay` — Zero-dependency CLI & Tor-aware Zero-Search-Leakage Mirror Daemon
//! for the Freebay Decentralized P2P Marketplace & Bitcoin L1 `DCAN` Physical-Asset Provenance.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use mastercoin_escrow::commerce_link::AdvertisedEscrowTerms;
use mastercoin_escrow::privacy::fill_os_random;
use mastercoin_escrow::{
    decode_freebay_dcan_anchor, ensure_provenance_clear_for_checkout_with_wot,
    load_or_new_wot_graph, parse_address_for_network, parse_anonymous_reviews_collection_json,
    parse_blinded_proofs_collection_json, parse_identity_card_json,
    parse_selective_merkle_bundle_json, parse_signed_listing_json, parse_trust_manifest_json,
    serialize_signed_listing_json, sync_mirror_into_directory_with_privacy,
    verify_freebay_dcan_provenance_proof, CircleListingKey, FreebayCategory,
    FreebayDcanProvenanceLog, FreebayDcanProvenanceProof, FreebayDirectory, FreebayFeedArtifact,
    FreebayListingKind, FreebayMirrorClient, FreebayMirrorServer, FreebayPropertyVaultBinding,
    FreebayProvenanceEventKind, FreebaySearchQuery, ItemCondition, ListingLifecycleState,
    ListingVisibility, PrivacyStandingPassport, SealedFreebayListing, SealedListingBucket,
    SignedFreebayListing, SignedListingStateUpdate, StandingDisclosureLevel, SubmitOutcome,
    WotGraph, FREEBAY_VERSION_V1, MAX_FREEBAY_ARTIFACT_JSON_BYTES, MAX_SEALED_LISTING_JSON_BYTES,
    MAX_STANDING_PASSPORT_JSON_BYTES,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::address::{Address, Network};
use mastercoin_wire::hex;
use mastercoin_wire::single_use::SingleUseStore;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return;
    }
    let cmd = args[0].as_str();
    let rest = &args[1..];
    let res = match cmd {
        "keygen" => cmd_keygen(rest),
        "listing-create" => cmd_listing_create(rest),
        "listing-update" => cmd_listing_update(rest),
        "listing-seal" => cmd_listing_seal(rest),
        "listing-unseal" => cmd_listing_unseal(rest),
        "standing-create" => cmd_standing_create(rest),
        "standing-verify" => cmd_standing_verify(rest),
        "dcan-prove" => cmd_dcan_prove(rest),
        "dcan-verify" => cmd_dcan_verify(rest),
        "mirror-serve" => cmd_mirror_serve(rest),
        "mirror-submit" => cmd_mirror_submit(rest),
        "search" => cmd_search(rest),
        _ => Err(format!("unknown subcommand '{cmd}' (run --help)")),
    };
    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn print_usage() {
    println!(
        "mastercoin-freebay — Freebay P2P Marketplace CLI, 3-Axis Privacy Dial, L1 DCAN & Tor Mirror\n\
         \n\
         SUBCOMMANDS:\n\
         \x20 keygen [--network mainnet|testnet|regtest]\n\
         \x20 listing-create (--wif <wif> | --wif-file <path>) --network <net> --receive-address <addr>\n\
         \x20                --title <str> --category <cat> --condition <cond> --summary <str>\n\
         \x20                --asset <str> --property-id <u32> --price-atomic <u64>\n\
         \x20                [--mode buy-now|auction] [--quantity <u32>]\n\
         \x20                [--visibility public|trusted-circle|direct-subaddress-only]\n\
         \x20                [--arbiter-pubkey <66hex> --timeout-blocks <u32> --arbiter-fee-bps <u16>]\n\
         \x20                [--allow-best-offer true|false] [--rails <r1,r2>]\n\
         \x20                [--ships-from <str>] [--onion <v3.onion:port>] [--media-sha256s <h1,h2>]\n\
         \x20                [--reserve-atomic <u64>] [--buy-it-now-atomic <u64>]\n\
         \x20                [--min-increment-bps <u16>] [--ends-at <u64>]\n\
         \x20                [--vault-id <str> --dcan-anchor <130hex> [--dcan-txid <64hex>]]\n\
         \x20                [--created-at <u64>] [--ttl-secs <u64>] [--out <file.json>]\n\
         \x20 listing-update (--wif <wif> | --wif-file <path>) --listing-id <64hex> --seq <u64>\n\
         \x20                --state <active:<qty>|sold-out|delisted> [--txid <64hex>]\n\
         \x20                [--timestamp <u64>] [--out <file.json>]\n\
         \x20 listing-seal --listing-file <listing.json> (--circle-key <64hex> | --circle-key-file <path>)\n\
         \x20              [--bucket 4k|16k|auto] [--timestamp <u64>] [--out <sealed.json>]\n\
         \x20 listing-unseal --sealed-file <sealed.json> (--circle-key <64hex> | --circle-key-file <path>)\n\
         \x20                [--timestamp <u64>] [--out <listing.json>]\n\
         \x20 standing-create (--wif <wif> | --wif-file <path>)\n\
         \x20                 --tier <stealth|blinded-proofs|reviews-merkle|full-passport>\n\
         \x20                 [--min-happy-trades <u32>] [--proofs-file <json>]\n\
         \x20                 [--min-rating <1..5>] [--reviews-file <json>]\n\
         \x20                 [--selective-merkle-file <json>] [--card-file <json>]\n\
         \x20                 [--created-at <u64>] [--ttl-secs <u64>] [--out <passport.json>]\n\
         \x20 standing-verify --file <passport.json> [--wot-store <path>] [--trust-manifest <json>]\n\
         \x20                 [--replay-store <wal>] [--timestamp <u64>]\n\
         \x20 dcan-prove (--wif <wif> | --wif-file <path>) --listing-file <listing.json>\n\
         \x20            --vault-id <str>\n\
         \x20            --event <title-minted|inspection-passed|service-record|warranty-issued|legal-hold-placed|legal-hold-released>\n\
         \x20            --summary <str> --evidence-sha256 <64hex> [--prev-proof-file <path>]\n\
         \x20            [--epoch-seq <u64>] [--timestamp <u64>] [--out <proof.json>]\n\
         \x20 dcan-verify --proof-file <proof.json> [--listing-file <listing.json>]\n\
         \x20             [--for-checkout true|false] [--wot-store <path>]\n\
         \x20 mirror-serve --bind <127.0.0.1:port> [--feed <path>]\n\
         \x20 mirror-submit --mirror <host:port> [--socks5 <127.0.0.1:port>] --file <artifact.json>\n\
         \x20 search --mirror <host:port> [--socks5 <127.0.0.1:port>] [--wot-store <path>]\n\
         \x20        [--circle-key <64hex> | --circle-key-file <path>]\n\
         \x20        [--keyword <str>] [--category <cat>] [--max-price-atomic <u64>] [--rail <str>]\n\
         \x20        [--trusted-only true|false] [--timestamp <u64>]"
    );
}

fn parse_flags(args: &[String], allowed: &[&str]) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    let mut i = 0usize;
    while i < args.len() {
        let key = args[i].as_str();
        if !key.starts_with("--") {
            return Err(format!("unexpected positional argument '{key}'"));
        }
        if !allowed.contains(&key) {
            return Err(format!("unknown option '{key}'"));
        }
        if i + 1 >= args.len() {
            return Err(format!("option '{key}' requires a value"));
        }
        if map.contains_key(key) {
            return Err(format!("duplicate option '{key}'"));
        }
        map.insert(key.to_string(), args[i + 1].clone());
        i += 2;
    }
    Ok(map)
}

fn req_flag<'a>(flags: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str, String> {
    flags
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| format!("missing required option '{name}'"))
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf {
        // SAFETY: `b` is a valid aligned mutable reference to `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

fn generate_random_secret_key(network: Network) -> Result<SecretKey, String> {
    for _ in 0..16 {
        let mut raw = [0u8; 32];
        fill_os_random(&mut raw)?;
        let res = SecretKey::from_bytes(raw, network);
        zeroize_bytes(&mut raw);
        if let Ok(sk) = res {
            return Ok(sk);
        }
    }
    Err("CSPRNG failed to produce a valid secp256k1 scalar".to_string())
}

fn load_secret_key_from_flags(
    flags: &BTreeMap<String, String>,
    wif_flag: &str,
    file_flag: &str,
) -> Result<SecretKey, String> {
    match (flags.get(wif_flag), flags.get(file_flag)) {
        (Some(_), Some(_)) => Err(format!("specify only one of '{wif_flag}' or '{file_flag}'")),
        (Some(w), None) => SecretKey::from_wif(w.trim())
            .map_err(|_| format!("invalid WIF provided via '{wif_flag}' (value redacted)")),
        (None, Some(path)) => {
            let f = File::open(path).map_err(|e| format!("open {file_flag}: {e}"))?;
            let mut raw = Vec::new();
            if let Err(e) = f.take(256).read_to_end(&mut raw) {
                zeroize_bytes(&mut raw);
                return Err(format!("read {file_flag}: {e}"));
            }
            let res = std::str::from_utf8(&raw)
                .map_err(|_| format!("{file_flag} is not valid UTF-8"))
                .and_then(|s| {
                    SecretKey::from_wif(s.trim())
                        .map_err(|_| format!("invalid WIF in '{file_flag}' (value redacted)"))
                });
            zeroize_bytes(&mut raw);
            res
        }
        (None, None) => Err(format!("missing required '{wif_flag}' or '{file_flag}'")),
    }
}

fn load_circle_key_from_flags(
    flags: &BTreeMap<String, String>,
    key_flag: &str,
    file_flag: &str,
) -> Result<CircleListingKey, String> {
    match (flags.get(key_flag), flags.get(file_flag)) {
        (Some(_), Some(_)) => Err(format!("specify only one of '{key_flag}' or '{file_flag}'")),
        (Some(k), None) => CircleListingKey::from_hex(k),
        (None, Some(path)) => {
            let f = File::open(path).map_err(|e| format!("open {file_flag}: {e}"))?;
            let mut raw = Vec::new();
            if let Err(e) = f.take(256).read_to_end(&mut raw) {
                zeroize_bytes(&mut raw);
                return Err(format!("read {file_flag}: {e}"));
            }
            let res = std::str::from_utf8(&raw)
                .map_err(|_| format!("{file_flag} is not valid UTF-8"))
                .and_then(CircleListingKey::from_hex);
            zeroize_bytes(&mut raw);
            res
        }
        (None, None) => Err(format!("missing required '{key_flag}' or '{file_flag}'")),
    }
}

fn load_optional_circle_keys(
    flags: &BTreeMap<String, String>,
) -> Result<Vec<CircleListingKey>, String> {
    if flags.contains_key("--circle-key") || flags.contains_key("--circle-key-file") {
        Ok(vec![load_circle_key_from_flags(
            flags,
            "--circle-key",
            "--circle-key-file",
        )?])
    } else {
        Ok(Vec::new())
    }
}

fn parse_network(s: Option<&str>) -> Result<(Network, &'static str), String> {
    match s.unwrap_or("mainnet").trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Ok((Network::Mainnet, "mainnet")),
        "testnet" | "test" | "signet" => Ok((Network::Testnet, "testnet")),
        "regtest" => Ok((Network::Regtest, "regtest")),
        other => Err(format!(
            "unsupported --network '{other}' (use mainnet, testnet, or regtest)"
        )),
    }
}

fn parse_bool_flag(s: &str, flag: &str) -> Result<bool, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        other => Err(format!(
            "invalid {flag} '{other}' (expected true or false)"
        )),
    }
}

fn parse_u64_flag(s: &str, flag: &str) -> Result<u64, String> {
    let t = s.trim();
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {flag} '{t}' (expected unsigned integer)"));
    }
    t.parse::<u64>()
        .map_err(|_| format!("{flag} integer overflow"))
}

fn parse_u32_flag(s: &str, flag: &str) -> Result<u32, String> {
    let v = parse_u64_flag(s, flag)?;
    u32::try_from(v).map_err(|_| format!("{flag} exceeds u32::MAX"))
}

fn parse_u16_flag(s: &str, flag: &str) -> Result<u16, String> {
    let v = parse_u64_flag(s, flag)?;
    u16::try_from(v).map_err(|_| format!("{flag} exceeds u16::MAX"))
}

fn parse_pubkey_33(s: &str, label: &str) -> Result<[u8; 33], String> {
    let t = s.trim();
    if t.len() != 66 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label} must be 66 hex chars (33 bytes)"));
    }
    let bytes = hex::decode(t).map_err(|_| format!("invalid hex for {label}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} decoded length mismatch"))
}

fn parse_bytes_32(s: &str, label: &str) -> Result<[u8; 32], String> {
    let t = s.trim();
    if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label} must be 64 hex chars (32 bytes)"));
    }
    let bytes = hex::decode(t).map_err(|_| format!("invalid hex for {label}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} decoded length mismatch"))
}

fn parse_dcan_anchor_65(s: &str, label: &str) -> Result<[u8; 65], String> {
    let t = s.trim();
    if t.len() != 130 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{label} must be 130 hex chars (65-byte Bitcoin L1 DCAN anchor)"
        ));
    }
    let bytes = hex::decode(t).map_err(|_| format!("invalid hex for {label}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} decoded length mismatch"))
}

fn parse_category(s: &str) -> Result<FreebayCategory, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "electronics" => Ok(FreebayCategory::Electronics),
        "collectibles" => Ok(FreebayCategory::Collectibles),
        "digital_software" | "digital-software" => Ok(FreebayCategory::DigitalSoftware),
        "custom_services" | "custom-services" => Ok(FreebayCategory::CustomServices),
        "home_and_tools" | "home-and-tools" => Ok(FreebayCategory::HomeAndTools),
        "apparel" => Ok(FreebayCategory::Apparel),
        "books_and_media" | "books-and-media" => Ok(FreebayCategory::BooksAndMedia),
        "other" => Ok(FreebayCategory::Other),
        other => Err(format!("unsupported --category '{other}'")),
    }
}

fn parse_condition(s: &str) -> Result<ItemCondition, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "new" => Ok(ItemCondition::New),
        "like_new" | "like-new" => Ok(ItemCondition::LikeNew),
        "good" => Ok(ItemCondition::Good),
        "fair" => Ok(ItemCondition::Fair),
        "digital" => Ok(ItemCondition::Digital),
        "service" => Ok(ItemCondition::Service),
        other => Err(format!("unsupported --condition '{other}'")),
    }
}

fn now_unix_secs() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| format!("system clock before UNIX epoch: {e}"))
}

fn read_bounded_utf8_file(path: &str, max_bytes: usize, label: &str) -> Result<String, String> {
    let f = File::open(path).map_err(|e| format!("open {label} '{path}': {e}"))?;
    let mut raw = Vec::new();
    f.take((max_bytes + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read {label} '{path}': {e}"))?;
    if raw.len() > max_bytes {
        return Err(format!("{label} '{path}' exceeds {max_bytes} byte cap"));
    }
    String::from_utf8(raw).map_err(|_| format!("{label} '{path}' is not valid UTF-8"))
}

fn write_json_atomic(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create output dir: {e}"))?;
        }
    }
    let mut rnd = [0u8; 8];
    fill_os_random(&mut rnd)?;
    let tmp_name = format!(
        "{}.tmp.{}.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("artifact.json"),
        std::process::id(),
        hex::encode(&rnd),
    );
    let tmp_path = path.with_file_name(tmp_name);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| format!("create temp output file: {e}"))?;
    if let Err(e) = f
        .write_all(content.as_bytes())
        .and_then(|()| f.write_all(b"\n"))
        .and_then(|()| f.sync_all())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write temp output file: {e}"));
    }
    drop(f);
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("rename output file: {e}")
    })
}

fn emit_output(json: &str, out_flag: Option<&String>) -> Result<(), String> {
    if let Some(p) = out_flag {
        write_json_atomic(Path::new(p), json)?;
    }
    println!("{json}");
    Ok(())
}

// ---------------------------------------------------------------------------
// Subcommands
// ---------------------------------------------------------------------------

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--network"])?;
    let (net, net_str) = parse_network(flags.get("--network").map(String::as_str))?;
    let sk = generate_random_secret_key(net)?;
    let pk = sk.compressed_pubkey();
    let p2pkh = Address::p2pkh_from_pubkey(&pk, net);
    let p2sh_p2wpkh = Address::p2sh_p2wpkh_from_pubkey(&pk, net);
    let mut wif = sk.to_wif();
    println!(
        "{{\"ok\":true,\"network\":\"{}\",\"wif\":\"{}\",\"pubkey\":\"{}\",\"p2pkh_address\":\"{}\",\"p2sh_p2wpkh_address\":\"{}\"}}",
        net_str,
        escape_json_str(&wif),
        hex::encode(&pk),
        escape_json_str(&p2pkh.encode()),
        escape_json_str(&p2sh_p2wpkh.encode()),
    );
    // SAFETY: zeroize heap WIF bytes immediately after stdout emission.
    unsafe { zeroize_bytes(wif.as_bytes_mut()) };
    Ok(())
}

fn cmd_listing_create(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--wif",
            "--wif-file",
            "--network",
            "--receive-address",
            "--title",
            "--category",
            "--condition",
            "--summary",
            "--asset",
            "--property-id",
            "--price-atomic",
            "--mode",
            "--quantity",
            "--visibility",
            "--arbiter-pubkey",
            "--timeout-blocks",
            "--arbiter-fee-bps",
            "--allow-best-offer",
            "--rails",
            "--ships-from",
            "--onion",
            "--media-sha256s",
            "--reserve-atomic",
            "--buy-it-now-atomic",
            "--min-increment-bps",
            "--ends-at",
            "--vault-id",
            "--dcan-anchor",
            "--dcan-txid",
            "--created-at",
            "--ttl-secs",
            "--out",
        ],
    )?;

    let seller_sk = load_secret_key_from_flags(&flags, "--wif", "--wif-file")?;
    let seller_pk = seller_sk.compressed_pubkey();
    let (network, _) = parse_network(Some(req_flag(&flags, "--network")?))?;
    let seller_receive_address =
        parse_address_for_network(req_flag(&flags, "--receive-address")?, network)?;
    let title = req_flag(&flags, "--title")?.to_string();
    let category = parse_category(req_flag(&flags, "--category")?)?;
    let condition = parse_condition(req_flag(&flags, "--condition")?)?;
    let summary = req_flag(&flags, "--summary")?.to_string();
    let settle_asset = req_flag(&flags, "--asset")?.to_string();
    let property_id = parse_u32_flag(req_flag(&flags, "--property-id")?, "--property-id")?;
    let price_atomic = parse_u64_flag(req_flag(&flags, "--price-atomic")?, "--price-atomic")?;

    let optional_arbiter = match (
        flags.get("--arbiter-pubkey"),
        flags.get("--timeout-blocks"),
        flags.get("--arbiter-fee-bps"),
    ) {
        (None, None, None) => None,
        (Some(pk_s), Some(tb_s), Some(fee_s)) => Some(AdvertisedEscrowTerms {
            arbiter_pubkey: parse_pubkey_33(pk_s, "--arbiter-pubkey")?,
            timeout_blocks: parse_u32_flag(tb_s, "--timeout-blocks")?,
            arbiter_fee_bps: parse_u16_flag(fee_s, "--arbiter-fee-bps")?,
        }),
        _ => {
            return Err(
                "--arbiter-pubkey, --timeout-blocks, and --arbiter-fee-bps must all be provided together"
                    .to_string(),
            )
        }
    };

    let accepted_rails: Vec<String> = match flags.get("--rails") {
        Some(r) => r
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        None => vec!["omni-l1".to_string()],
    };

    let media_sha256s: Vec<[u8; 32]> = match flags.get("--media-sha256s") {
        Some(raw) if !raw.trim().is_empty() => raw
            .split(',')
            .map(|h| parse_bytes_32(h, "--media-sha256s"))
            .collect::<Result<Vec<_>, _>>()?,
        _ => Vec::new(),
    };

    let created_at_unix = match flags.get("--created-at") {
        Some(s) => parse_u64_flag(s, "--created-at")?,
        None => now_unix_secs()?,
    };
    let ttl_secs = match flags.get("--ttl-secs") {
        Some(s) => parse_u64_flag(s, "--ttl-secs")?,
        None => 7 * 86_400,
    };
    let expires_at_unix = created_at_unix
        .checked_add(ttl_secs)
        .ok_or_else(|| "expires_at_unix addition overflow".to_string())?;

    let mode = flags
        .get("--mode")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "buy-now".to_string());

    let kind = match mode.as_str() {
        "buy-now" | "buy_it_now" | "buyitnow" => {
            let quantity_available = match flags.get("--quantity") {
                Some(q) => parse_u32_flag(q, "--quantity")?,
                None => 1,
            };
            let allow_best_offer = match flags.get("--allow-best-offer") {
                Some(b) => parse_bool_flag(b, "--allow-best-offer")?,
                None => false,
            };
            FreebayListingKind::BuyItNow {
                price_atomic,
                quantity_available,
                optional_arbiter,
                allow_best_offer,
            }
        }
        "auction" | "english-auction" | "english_auction" => {
            let reserve_atomic = match flags.get("--reserve-atomic") {
                Some(s) => Some(parse_u64_flag(s, "--reserve-atomic")?),
                None => None,
            };
            let buy_it_now_atomic = match flags.get("--buy-it-now-atomic") {
                Some(s) => Some(parse_u64_flag(s, "--buy-it-now-atomic")?),
                None => None,
            };
            let min_increment_bps = match flags.get("--min-increment-bps") {
                Some(s) => parse_u16_flag(s, "--min-increment-bps")?,
                None => 500,
            };
            let ends_at_unix = match flags.get("--ends-at") {
                Some(s) => parse_u64_flag(s, "--ends-at")?,
                None => expires_at_unix,
            };
            FreebayListingKind::EnglishAuction {
                starting_bid_atomic: price_atomic,
                reserve_atomic,
                buy_it_now_atomic,
                min_increment_bps,
                ends_at_unix,
                anti_snipe_window_secs: 300,
                anti_snipe_extend_secs: 300,
                optional_arbiter,
            }
        }
        other => {
            return Err(format!(
                "unsupported --mode '{other}' (expected buy-now or auction)"
            ))
        }
    };

    let property_vault = match (
        flags.get("--vault-id"),
        flags.get("--dcan-anchor"),
        flags.get("--dcan-txid"),
    ) {
        (None, None, None) => None,
        (Some(vid), Some(anchor_hex), txid_opt) => {
            let anchor_bytes = parse_dcan_anchor_65(anchor_hex, "--dcan-anchor")?;
            let l1_anchor_txid = match txid_opt {
                Some(t) => Some(parse_bytes_32(t, "--dcan-txid")?),
                None => None,
            };
            Some(FreebayPropertyVaultBinding::new(
                vid.clone(),
                anchor_bytes,
                l1_anchor_txid,
            )?)
        }
        (None, None, Some(_)) => {
            return Err("--dcan-txid requires --vault-id and --dcan-anchor".to_string())
        }
        _ => {
            return Err("--vault-id and --dcan-anchor must both be provided together".to_string())
        }
    };

    let visibility = match flags.get("--visibility") {
        Some(v) => ListingVisibility::parse(v)?,
        None => ListingVisibility::Public,
    };

    let mut salt = [0u8; 32];
    fill_os_random(&mut salt)?;
    let listing_id =
        SignedFreebayListing::derive_listing_id(&seller_pk, &title, created_at_unix, &salt);

    let mut listing = SignedFreebayListing {
        version: FREEBAY_VERSION_V1,
        listing_id,
        seller_pubkey: seller_pk,
        seller_receive_address,
        network,
        title,
        category,
        condition,
        summary,
        media_sha256s,
        settle_asset,
        property_id,
        accepted_rails,
        ships_from_region: flags.get("--ships-from").cloned(),
        private_onion: flags.get("--onion").cloned(),
        kind,
        created_at_unix,
        expires_at_unix,
        property_vault,
        visibility,
        signature: Vec::new(),
    };
    listing.sign(&seller_sk)?;

    let json = serialize_signed_listing_json(&listing);
    emit_output(&json, flags.get("--out"))
}

fn cmd_listing_seal(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--listing-file",
            "--circle-key",
            "--circle-key-file",
            "--bucket",
            "--timestamp",
            "--out",
        ],
    )?;

    let listing = load_verified_listing_file(req_flag(&flags, "--listing-file")?)?;
    let circle_key = load_circle_key_from_flags(&flags, "--circle-key", "--circle-key-file")?;
    let requested_bucket = match flags.get("--bucket").map(|s| s.trim().to_ascii_lowercase()) {
        None => None,
        Some(b) if b == "auto" => None,
        Some(b) if b == "4k" || b == "4096" => Some(SealedListingBucket::Bucket4K),
        Some(b) if b == "16k" || b == "16384" => Some(SealedListingBucket::Bucket16K),
        Some(other) => {
            return Err(format!(
                "unsupported --bucket '{other}' (expected 4k, 16k, or auto)"
            ))
        }
    };
    let now_unix = match flags.get("--timestamp") {
        Some(s) => parse_u64_flag(s, "--timestamp")?,
        None => now_unix_secs()?,
    };

    let sealed = SealedFreebayListing::seal(
        &listing,
        circle_key.as_bytes(),
        requested_bucket,
        now_unix,
    )?;
    let json = FreebayFeedArtifact::SealedListing(sealed).to_json();
    emit_output(&json, flags.get("--out"))
}

fn cmd_listing_unseal(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--sealed-file",
            "--circle-key",
            "--circle-key-file",
            "--timestamp",
            "--out",
        ],
    )?;

    let raw = read_bounded_utf8_file(
        req_flag(&flags, "--sealed-file")?,
        MAX_SEALED_LISTING_JSON_BYTES,
        "sealed listing file",
    )?;
    let sealed = SealedFreebayListing::from_json(&raw)?;
    let circle_key = load_circle_key_from_flags(&flags, "--circle-key", "--circle-key-file")?;
    let now_unix = match flags.get("--timestamp") {
        Some(s) => parse_u64_flag(s, "--timestamp")?,
        None => now_unix_secs()?,
    };

    match sealed.try_unseal(circle_key.as_bytes(), now_unix)? {
        Some(listing) => {
            let listing_json = serialize_signed_listing_json(&listing);
            if let Some(p) = flags.get("--out") {
                write_json_atomic(Path::new(p), &listing_json)?;
            }
            println!(
                "{{\"ok\":true,\"matched_circle\":true,\"listing_id\":\"{}\",\"visibility\":\"{}\",\"listing\":{}}}",
                hex::encode(&listing.listing_id),
                listing.visibility.as_str(),
                listing_json
            );
            Ok(())
        }
        None => {
            println!("{{\"ok\":true,\"matched_circle\":false,\"listing\":null}}");
            Ok(())
        }
    }
}

fn cmd_standing_create(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--wif",
            "--wif-file",
            "--tier",
            "--min-happy-trades",
            "--proofs-file",
            "--min-rating",
            "--reviews-file",
            "--selective-merkle-file",
            "--card-file",
            "--created-at",
            "--ttl-secs",
            "--out",
        ],
    )?;

    let seller_sk = load_secret_key_from_flags(&flags, "--wif", "--wif-file")?;
    let created_at_unix = match flags.get("--created-at") {
        Some(s) => parse_u64_flag(s, "--created-at")?,
        None => now_unix_secs()?,
    };
    let ttl_secs = match flags.get("--ttl-secs") {
        Some(s) => parse_u64_flag(s, "--ttl-secs")?,
        None => 7 * 86_400,
    };
    let expires_at_unix = created_at_unix
        .checked_add(ttl_secs)
        .ok_or_else(|| "expires_at_unix addition overflow".to_string())?;

    let tier = req_flag(&flags, "--tier")?.trim().to_ascii_lowercase();
    let level = match tier.as_str() {
        "stealth" | "zero-history-stealth" | "zero_history_stealth" => {
            StandingDisclosureLevel::ZeroHistoryStealth
        }
        "blinded-proofs" | "threshold-blinded-proofs" | "threshold_blinded_proofs" => {
            let proofs_raw = read_bounded_utf8_file(
                req_flag(&flags, "--proofs-file")?,
                MAX_STANDING_PASSPORT_JSON_BYTES,
                "--proofs-file",
            )?;
            let blinded_proofs = parse_blinded_proofs_collection_json(&proofs_raw)?;
            let claimed_min_happy_trades = match flags.get("--min-happy-trades") {
                Some(s) => parse_u32_flag(s, "--min-happy-trades")?,
                None => u32::try_from(blinded_proofs.len())
                    .map_err(|_| "blinded_proofs count exceeds u32::MAX".to_string())?,
            };
            StandingDisclosureLevel::ThresholdBlindedProofs {
                claimed_min_happy_trades,
                blinded_proofs,
            }
        }
        "reviews-merkle"
        | "curated-reviews-merkle"
        | "curated_blind_reviews_and_selective_merkle" => {
            let min_rating_stars = match flags.get("--min-rating") {
                Some(s) => {
                    let v = parse_u32_flag(s, "--min-rating")?;
                    u8::try_from(v).map_err(|_| "--min-rating exceeds u8::MAX".to_string())?
                }
                None => 4,
            };
            let blind_reviews = match flags.get("--reviews-file") {
                Some(p) => {
                    let raw = read_bounded_utf8_file(
                        p,
                        MAX_STANDING_PASSPORT_JSON_BYTES,
                        "--reviews-file",
                    )?;
                    parse_anonymous_reviews_collection_json(&raw)?
                }
                None => Vec::new(),
            };
            let selective_merkle_proofs = match flags.get("--selective-merkle-file") {
                Some(p) => {
                    let raw = read_bounded_utf8_file(
                        p,
                        MAX_STANDING_PASSPORT_JSON_BYTES,
                        "--selective-merkle-file",
                    )?;
                    parse_selective_merkle_bundle_json(&raw)?
                }
                None => Vec::new(),
            };
            StandingDisclosureLevel::CuratedBlindReviewsAndSelectiveMerkle {
                min_rating_stars,
                blind_reviews,
                selective_merkle_proofs,
            }
        }
        "full-passport" | "full-public-passport" | "full_public_passport" => {
            let card_raw = read_bounded_utf8_file(
                req_flag(&flags, "--card-file")?,
                MAX_STANDING_PASSPORT_JSON_BYTES,
                "--card-file",
            )?;
            let card = parse_identity_card_json(&card_raw)?;
            let blinded_proofs = match flags.get("--proofs-file") {
                Some(p) => {
                    let raw = read_bounded_utf8_file(
                        p,
                        MAX_STANDING_PASSPORT_JSON_BYTES,
                        "--proofs-file",
                    )?;
                    parse_blinded_proofs_collection_json(&raw)?
                }
                None => Vec::new(),
            };
            let blind_reviews = match flags.get("--reviews-file") {
                Some(p) => {
                    let raw = read_bounded_utf8_file(
                        p,
                        MAX_STANDING_PASSPORT_JSON_BYTES,
                        "--reviews-file",
                    )?;
                    parse_anonymous_reviews_collection_json(&raw)?
                }
                None => Vec::new(),
            };
            StandingDisclosureLevel::FullPublicPassport {
                card,
                blinded_proofs,
                blind_reviews,
            }
        }
        other => {
            return Err(format!(
                "unsupported --tier '{other}' (expected stealth, blinded-proofs, reviews-merkle, or full-passport)"
            ))
        }
    };

    let passport = PrivacyStandingPassport::create_signed(
        &seller_sk,
        created_at_unix,
        expires_at_unix,
        level,
    )?;
    let json = passport.to_json();
    emit_output(&json, flags.get("--out"))
}

fn cmd_standing_verify(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--file",
            "--wot-store",
            "--trust-manifest",
            "--replay-store",
            "--timestamp",
        ],
    )?;

    let raw = read_bounded_utf8_file(
        req_flag(&flags, "--file")?,
        MAX_STANDING_PASSPORT_JSON_BYTES,
        "standing passport file",
    )?;
    let passport = PrivacyStandingPassport::from_unverified_json(&raw)?;
    let wot_opt = match flags.get("--wot-store") {
        Some(p) => Some(load_or_new_wot_graph(Path::new(p))?),
        None => None,
    };
    let manifest_opt = match flags.get("--trust-manifest") {
        Some(p) => {
            let m_raw = read_bounded_utf8_file(
                p,
                MAX_STANDING_PASSPORT_JSON_BYTES,
                "--trust-manifest",
            )?;
            Some(parse_trust_manifest_json(&m_raw)?)
        }
        None => None,
    };
    let store_opt = match flags.get("--replay-store") {
        Some(p) => {
            let path = Path::new(p);
            let st = if path.exists() {
                SingleUseStore::open(path).map_err(|e| format!("open --replay-store: {e}"))?
            } else {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)
                            .map_err(|e| format!("create --replay-store dir: {e}"))?;
                    }
                }
                SingleUseStore::create(path).map_err(|e| format!("create --replay-store: {e}"))?
            };
            Some(st)
        }
        None => None,
    };
    let now_unix = match flags.get("--timestamp") {
        Some(t) => parse_u64_flag(t, "--timestamp")?,
        None => now_unix_secs()?,
    };

    let report = passport.verify_with_opt_replay_store_and_manifest(
        wot_opt.as_ref(),
        manifest_opt.as_ref(),
        store_opt.as_ref(),
        now_unix,
    )?;
    println!("{}", report.to_json());
    Ok(())
}

fn cmd_listing_update(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--wif",
            "--wif-file",
            "--listing-id",
            "--seq",
            "--state",
            "--txid",
            "--timestamp",
            "--out",
        ],
    )?;

    let seller_sk = load_secret_key_from_flags(&flags, "--wif", "--wif-file")?;
    let listing_id = parse_bytes_32(req_flag(&flags, "--listing-id")?, "--listing-id")?;
    let seq = parse_u64_flag(req_flag(&flags, "--seq")?, "--seq")?;
    let state_raw = req_flag(&flags, "--state")?.trim();
    let txid_opt = match flags.get("--txid") {
        Some(t) => Some(parse_bytes_32(t, "--txid")?),
        None => None,
    };

    let new_state = if let Some(qty_str) = state_raw.strip_prefix("active:") {
        if txid_opt.is_some() {
            return Err("--txid is supported only with --state sold-out".to_string());
        }
        let remaining_qty = parse_u32_flag(qty_str, "--state active:<qty>")?;
        ListingLifecycleState::Active { remaining_qty }
    } else {
        match state_raw.to_ascii_lowercase().as_str() {
            "sold-out" | "sold_out" => ListingLifecycleState::SoldOut {
                settlement_txid: txid_opt,
            },
            "delisted" => {
                if txid_opt.is_some() {
                    return Err("--txid is supported only with --state sold-out".to_string());
                }
                ListingLifecycleState::Delisted
            }
            other => {
                return Err(format!(
                    "unsupported --state '{other}' (use active:<qty>, sold-out, or delisted)"
                ))
            }
        }
    };

    let updated_at_unix = match flags.get("--timestamp") {
        Some(s) => parse_u64_flag(s, "--timestamp")?,
        None => now_unix_secs()?,
    };

    let upd = SignedListingStateUpdate::create_signed(
        &seller_sk,
        listing_id,
        seq,
        new_state,
        updated_at_unix,
    )?;
    let json = FreebayFeedArtifact::StateUpdate(upd).to_json();
    emit_output(&json, flags.get("--out"))
}

fn load_verified_listing_file(path: &str) -> Result<SignedFreebayListing, String> {
    let raw = read_bounded_utf8_file(path, MAX_FREEBAY_ARTIFACT_JSON_BYTES, "listing file")?;
    parse_signed_listing_json(&raw)
}

fn load_verified_proof_file(path: &str) -> Result<FreebayDcanProvenanceProof, String> {
    let raw = read_bounded_utf8_file(path, MAX_FREEBAY_ARTIFACT_JSON_BYTES, "proof file")?;
    match FreebayFeedArtifact::from_verified_json(&raw)? {
        FreebayFeedArtifact::DcanProvenance(p) => Ok(p),
        other => Err(format!(
            "expected 'dcan_provenance' artifact in '{path}', got '{}'",
            other.kind_str()
        )),
    }
}

fn cmd_dcan_prove(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--wif",
            "--wif-file",
            "--listing-file",
            "--vault-id",
            "--event",
            "--summary",
            "--evidence-sha256",
            "--prev-proof-file",
            "--epoch-seq",
            "--timestamp",
            "--out",
        ],
    )?;

    let issuer_sk = load_secret_key_from_flags(&flags, "--wif", "--wif-file")?;
    let listing = load_verified_listing_file(req_flag(&flags, "--listing-file")?)?;
    let vault_id = req_flag(&flags, "--vault-id")?.to_string();
    let event_kind = FreebayProvenanceEventKind::parse(req_flag(&flags, "--event")?)?;
    let summary = req_flag(&flags, "--summary")?.to_string();
    let evidence_sha256 =
        parse_bytes_32(req_flag(&flags, "--evidence-sha256")?, "--evidence-sha256")?;
    let recorded_at_unix = match flags.get("--timestamp") {
        Some(s) => parse_u64_flag(s, "--timestamp")?,
        None => now_unix_secs()?,
    };
    let active_legal_hold = event_kind == FreebayProvenanceEventKind::LegalHoldPlaced;

    let mut log = FreebayDcanProvenanceLog::new();
    let default_epoch_seq = if let Some(prev_path) = flags.get("--prev-proof-file") {
        let prev_proof = load_verified_proof_file(prev_path)?;
        verify_freebay_dcan_provenance_proof(&prev_proof, Some(&listing))?;
        if prev_proof.claim.asset_vault_id != vault_id {
            return Err(format!(
                "--vault-id ('{vault_id}') does not match --prev-proof-file asset_vault_id ('{}')",
                prev_proof.claim.asset_vault_id
            ));
        }
        let prev_anchor = decode_freebay_dcan_anchor(&prev_proof.anchor_65_hex)?;
        if prev_proof.entry_count != 1 || prev_proof.claim.seq != 0 {
            return Err(
                "--prev-proof-file chaining requires a genesis seq=0 single-entry proof; omit --prev-proof-file and increment --epoch-seq for a new epoch batch"
                    .to_string(),
            );
        }
        log.append_claim(prev_proof.claim)?;
        prev_anchor.epoch_seq.saturating_add(1)
    } else {
        1
    };

    let epoch_seq = match flags.get("--epoch-seq") {
        Some(s) => parse_u64_flag(s, "--epoch-seq")?,
        None => default_epoch_seq,
    };

    log.append_signed_claim(
        &issuer_sk,
        vault_id,
        listing.listing_id,
        listing.seller_pubkey,
        event_kind,
        summary,
        evidence_sha256,
        active_legal_hold,
        recorded_at_unix,
    )?;

    let proof = log.export_proof(epoch_seq, log.len() - 1)?;
    verify_freebay_dcan_provenance_proof(&proof, Some(&listing))?;
    let json = FreebayFeedArtifact::DcanProvenance(proof).to_json();
    emit_output(&json, flags.get("--out"))
}

fn cmd_dcan_verify(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &["--proof-file", "--listing-file", "--for-checkout", "--wot-store"],
    )?;

    let proof = load_verified_proof_file(req_flag(&flags, "--proof-file")?)?;
    let listing_opt = match flags.get("--listing-file") {
        Some(p) => Some(load_verified_listing_file(p)?),
        None => None,
    };
    let for_checkout = match flags.get("--for-checkout") {
        Some(b) => parse_bool_flag(b, "--for-checkout")?,
        None => false,
    };

    if for_checkout {
        if let Some(ref listing) = listing_opt {
            // WoT-aware gate: fail closed with an empty graph when no store is
            // supplied, so only the seller or advertised arbiter can pass.
            let wot = match flags.get("--wot-store") {
                Some(p) => load_or_new_wot_graph(Path::new(p))?,
                None => WotGraph::new(),
            };
            ensure_provenance_clear_for_checkout_with_wot(&proof, listing, &wot)?;
        } else {
            verify_freebay_dcan_provenance_proof(&proof, None)?;
            if proof.claim.active_legal_hold {
                return Err(format!(
                    "checkout blocked: asset vault '{}' is under an active DCAN legal hold (seq={}, event={})",
                    proof.claim.asset_vault_id,
                    proof.claim.seq,
                    proof.claim.event_kind.as_str()
                ));
            }
        }
    } else {
        verify_freebay_dcan_provenance_proof(&proof, listing_opt.as_ref())?;
    }

    let anchor = decode_freebay_dcan_anchor(&proof.anchor_65_hex)?;
    println!(
        "{{\"ok\":true,\"for_checkout\":{},\"epoch_seq\":{},\"seq\":{},\"entry_index\":{},\"entry_count\":{},\"asset_vault_id\":\"{}\",\"listing_id\":\"{}\",\"event_kind\":\"{}\",\"active_legal_hold\":{},\"anchor_65_hex\":\"{}\"}}",
        for_checkout,
        anchor.epoch_seq,
        proof.claim.seq,
        proof.entry_index,
        proof.entry_count,
        escape_json_str(&proof.claim.asset_vault_id),
        hex::encode(&proof.claim.listing_id),
        proof.claim.event_kind.as_str(),
        proof.claim.active_legal_hold,
        escape_json_str(&proof.anchor_65_hex),
    );
    Ok(())
}

fn cmd_mirror_serve(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--bind", "--feed"])?;
    let bind_addr: SocketAddr = req_flag(&flags, "--bind")?
        .trim()
        .parse()
        .map_err(|_| "invalid --bind SocketAddr (expected e.g. 127.0.0.1:18950)".to_string())?;
    let feed_path = flags.get("--feed").map(PathBuf::from);
    let server = FreebayMirrorServer::bind(bind_addr, feed_path)?;
    println!(
        "{{\"ok\":true,\"listening\":\"{}\"}}",
        escape_json_str(&server.local_addr().to_string())
    );
    let _ = std::io::stdout().flush();
    server.wait();
    Ok(())
}

fn parse_optional_socks5(flags: &BTreeMap<String, String>) -> Result<Option<SocketAddr>, String> {
    match flags.get("--socks5") {
        Some(s) => s
            .trim()
            .parse::<SocketAddr>()
            .map(Some)
            .map_err(|_| "invalid --socks5 SocketAddr (expected e.g. 127.0.0.1:9050)".to_string()),
        None => Ok(None),
    }
}

fn cmd_mirror_submit(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--mirror", "--socks5", "--file"])?;
    let mirror = req_flag(&flags, "--mirror")?;
    let socks5 = parse_optional_socks5(&flags)?;
    let raw = read_bounded_utf8_file(
        req_flag(&flags, "--file")?,
        MAX_FREEBAY_ARTIFACT_JSON_BYTES,
        "artifact file",
    )?;
    let artifact = FreebayFeedArtifact::from_verified_json(&raw)?;
    let client = FreebayMirrorClient::new(mirror, socks5)?;
    match client.submit_artifact_status(&artifact)? {
        SubmitOutcome::Accepted { seq } => {
            println!(
                "{{\"ok\":true,\"duplicate\":false,\"seq\":{},\"artifact_kind\":\"{}\"}}",
                seq,
                artifact.kind_str()
            );
        }
        SubmitOutcome::Duplicate => {
            println!(
                "{{\"ok\":true,\"duplicate\":true,\"seq\":null,\"artifact_kind\":\"{}\"}}",
                artifact.kind_str()
            );
        }
    }
    Ok(())
}

fn cmd_search(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--mirror",
            "--socks5",
            "--wot-store",
            "--circle-key",
            "--circle-key-file",
            "--keyword",
            "--category",
            "--max-price-atomic",
            "--rail",
            "--trusted-only",
            "--timestamp",
        ],
    )?;

    let mirror = req_flag(&flags, "--mirror")?;
    let socks5 = parse_optional_socks5(&flags)?;
    let wot = match flags.get("--wot-store") {
        Some(p) => load_or_new_wot_graph(Path::new(p))?,
        None => WotGraph::new(),
    };
    let circle_keys = load_optional_circle_keys(&flags)?;
    let trusted_network_only = match flags.get("--trusted-only") {
        Some(b) => parse_bool_flag(b, "--trusted-only")?,
        None => false,
    };
    let category = match flags.get("--category") {
        Some(c) => Some(parse_category(c)?),
        None => None,
    };
    let max_price_atomic = match flags.get("--max-price-atomic") {
        Some(p) => Some(parse_u64_flag(p, "--max-price-atomic")?),
        None => None,
    };
    let now_unix = match flags.get("--timestamp") {
        Some(t) => parse_u64_flag(t, "--timestamp")?,
        None => now_unix_secs()?,
    };

    let client = FreebayMirrorClient::new(mirror, socks5)?;
    let mut directory = FreebayDirectory::new();
    let mut provenance_map: BTreeMap<[u8; 32], FreebayDcanProvenanceProof> = BTreeMap::new();
    let sync_rep = sync_mirror_into_directory_with_privacy(
        &client,
        0,
        &mut directory,
        &mut provenance_map,
        &circle_keys,
        None,
        &wot,
        now_unix,
    )?;

    let query = FreebaySearchQuery {
        category,
        keyword: flags.get("--keyword").cloned(),
        max_price_atomic,
        required_rail: flags.get("--rail").cloned(),
        trusted_network_only,
        zero_escrow_digital_only: false,
    };
    let hits = directory.search(&query, &wot, now_unix);

    let items_json: Vec<String> = hits
        .iter()
        .map(|hit| {
            let prov_opt = provenance_map.get(&hit.listing.listing_id);
            let dcan_verified = prov_opt.is_some_and(|p| !p.claim.active_legal_hold);
            let vault_json = match prov_opt {
                Some(p) => format!("\"{}\"", escape_json_str(&p.claim.asset_vault_id)),
                None => "null".to_string(),
            };
            let event_json = match prov_opt {
                Some(p) => format!("\"{}\"", p.claim.event_kind.as_str()),
                None => "null".to_string(),
            };
            let asset_vault_id_json = match &hit.listing.property_vault {
                Some(pv) => format!("\"{}\"", escape_json_str(&pv.asset_vault_id)),
                None => "null".to_string(),
            };
            format!(
                "{{\"listing_id\":\"{}\",\"title\":\"{}\",\"category\":\"{}\",\"condition\":\"{}\",\"visibility\":\"{}\",\"seller_pubkey\":\"{}\",\"settle_asset\":\"{}\",\"property_id\":{},\"headline_price_atomic\":{},\"ranking_score\":{},\"wot_verdict\":\"{}\",\"wot_score\":{},\"trust_badge\":\"{}\",\"has_property_vault\":{},\"asset_vault_id\":{},\"dcan_verified\":{},\"dcan_vault_id\":{},\"dcan_event_kind\":{},\"active_legal_hold\":false}}",
                hex::encode(&hit.listing.listing_id),
                escape_json_str(&hit.listing.title),
                hit.listing.category.as_str(),
                hit.listing.condition.as_str(),
                hit.listing.visibility.as_str(),
                hex::encode(&hit.listing.seller_pubkey),
                escape_json_str(&hit.listing.settle_asset),
                hit.listing.property_id,
                hit.listing.headline_price_atomic(),
                hit.ranking_score,
                hit.wot_eval.verdict.as_str(),
                hit.wot_eval.score,
                escape_json_str(&hit.trust_badge),
                hit.has_property_vault,
                asset_vault_id_json,
                dcan_verified,
                vault_json,
                event_json,
            )
        })
        .collect();

    println!(
        "{{\"ok\":true,\"synced_items\":{},\"sealed_listings_unsealed\":{},\"stealth_envelopes_observed\":{},\"legal_holds_fenced\":{},\"count\":{},\"results\":[{}]}}",
        sync_rep.fetched,
        sync_rep.sealed_listings_unsealed,
        sync_rep.stealth_envelopes_observed,
        sync_rep.legal_holds_active,
        hits.len(),
        items_json.join(",")
    );
    Ok(())
}
