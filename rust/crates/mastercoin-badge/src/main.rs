//! `mastercoin-badge` CLI — inspect opt-in `MSC` tiers and run live ZK badge + E2EE forum demos.

use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use mastercoin_badge::{
    open_and_verify_forum_post, prove_zk_msc_badge, seal_forum_post, verify_zk_msc_badge,
    ForumRelayConfig, ForumRelayServer, ForumRoomKey, ForumRoomLog, MscTier,
    ShieldedMscNotePublic, ShieldedMscNoteSecret, ZkBadgeScope, DEFAULT_MAX_ROOMS,
    WILLETS_PER_MSC,
};
use mastercoin_shielded::secp256k1::random_scalar_from_urandom;
use mastercoin_tx::SecretKey;
use mastercoin_wire::{hex, Network};

fn usage() {
    eprintln!(
        "mastercoin-badge — opt-in MSC ownership badges & private L2 discussion rooms

Usage:
  mastercoin-badge tiers
  mastercoin-badge demo-zk-badge [--tier <spark|1msc|10msc|100msc|1000msc|willets:N>]
                                 [--balance-msc <u64>] [--ring-size <2..64>]
                                 [--forum <scope_id>] [--handle <name>]
  mastercoin-badge serve-forum   [--listen 127.0.0.1:18950] [--data-dir <path>]
                                 [--admin-token-env MASTERCOIN_FORUM_ADMIN_TOKEN]
                                 [--min-l1-age-blocks 0] [--allow-non-loopback]
"
    );
}

fn cmd_tiers() {
    println!("Opt-in MSC Ownership Tiers (Property ID 1 — zero tolling, zero burns):");
    for tier in [
        MscTier::Spark,
        MscTier::Holder,
        MscTier::Steward,
        MscTier::Patron,
        MscTier::Whale,
    ] {
        println!(
            "  {:12}  min_willets = {:>15}",
            tier.label(),
            tier.min_willets()
        );
    }
}

fn cmd_demo_zk_badge(args: &[String]) -> Result<(), String> {
    let mut tier = MscTier::Holder;
    let mut balance_msc: u64 = 5;
    let mut ring_size: usize = 8;
    let mut forum = "forum:mastercoin-dev".to_string();
    let mut handle = "msc_holder".to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tier" => {
                i += 1;
                tier = MscTier::parse_cli(args.get(i).ok_or("missing --tier")?)?;
            }
            "--balance-msc" => {
                i += 1;
                balance_msc = args
                    .get(i)
                    .ok_or("missing --balance-msc")?
                    .parse()
                    .map_err(|_| "invalid --balance-msc u64")?;
            }
            "--ring-size" => {
                i += 1;
                ring_size = args
                    .get(i)
                    .ok_or("missing --ring-size")?
                    .parse()
                    .map_err(|_| "invalid --ring-size usize")?;
                if !(2..=64).contains(&ring_size) {
                    return Err("--ring-size must be in 2..=64 for demo".to_string());
                }
            }
            "--forum" => {
                i += 1;
                forum = args.get(i).ok_or("missing --forum")?.clone();
            }
            "--handle" => {
                i += 1;
                handle = args.get(i).ok_or("missing --handle")?.clone();
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }

    let balance_willets = balance_msc
        .checked_mul(WILLETS_PER_MSC)
        .ok_or("balance_msc overflow")?;
    let secret_idx = ring_size / 2;
    let mut ring: Vec<ShieldedMscNotePublic> = Vec::with_capacity(ring_size);
    let mut secret_opt = None;
    for idx in 0..ring_size {
        let sec = ShieldedMscNoteSecret {
            note_sk: random_scalar_from_urandom(),
            value_willets: if idx == secret_idx {
                balance_willets
            } else {
                ((idx as u64) + 1) * WILLETS_PER_MSC
            },
            blinding: random_scalar_from_urandom(),
        };
        ring.push(sec.to_public()?);
        if idx == secret_idx {
            secret_opt = Some(sec);
        }
    }
    let secret = secret_opt.expect("secret");
    let posting_sk = SecretKey::from_bytes([0x42; 32], Network::Mainnet)?;
    let scope = ZkBadgeScope {
        network: Network::Mainnet,
        scope_id: forum.clone(),
        epoch: 1,
        tier,
        handle,
        posting_pubkey_xonly: posting_sk.xonly_pubkey(),
    };

    let badge = prove_zk_msc_badge(&ring, secret_idx, &secret, scope)?;
    verify_zk_msc_badge(&ring, &badge, Network::Mainnet, &forum, 1, tier)?;

    let room_key = ForumRoomKey::generate();
    let mut room = ForumRoomLog::new(Network::Mainnet, &forum, 1, tier)?;
    let admitted = room.admit_zk_member(&ring, &badge)?;
    let env = seal_forum_post(
        &room_key,
        &badge,
        &posting_sk,
        1,
        "Hello from an opt-in ZK-verified MSC holder!",
    )?;
    room.append_encrypted_envelope(&env)?;
    let opened = open_and_verify_forum_post(&room_key, &forum, 1, &admitted, &env)?;
    let history_root = room.history_merkle_root()?;

    println!(
        "{{\"status\":\"VERIFIED\",\"badge\":\"{}\",\"forum\":\"{}\",\"epoch\":1,\"ring_size\":{},\"balance_disclosed\":false,\"scoped_nullifier\":\"{}\",\"history_merkle_root\":\"{}\",\"decrypted_post\":\"{}\"}}",
        opened.author_tier.label(),
        opened.forum_id,
        ring_size,
        hex::encode(&badge.scoped_nullifier),
        hex::encode(&history_root),
        opened.body,
    );
    Ok(())
}

fn cmd_serve_forum(args: &[String]) -> Result<(), String> {
    let mut bind_addr: SocketAddr = "127.0.0.1:18950".parse().expect("valid default addr");
    let mut allow_non_loopback = false;
    let mut data_dir: Option<PathBuf> = None;
    let mut admin_token_env = "MASTERCOIN_FORUM_ADMIN_TOKEN".to_string();
    let mut min_l1_age_blocks: u32 = 0;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" => {
                i += 1;
                bind_addr = args
                    .get(i)
                    .ok_or("missing --listen <host:port>")?
                    .parse()
                    .map_err(|_| "invalid --listen socket address")?;
            }
            "--data-dir" => {
                i += 1;
                data_dir = Some(PathBuf::from(args.get(i).ok_or("missing --data-dir <path>")?));
            }
            "--admin-token-env" => {
                i += 1;
                admin_token_env = args.get(i).ok_or("missing --admin-token-env <VAR>")?.clone();
            }
            "--min-l1-age-blocks" => {
                i += 1;
                min_l1_age_blocks = args
                    .get(i)
                    .ok_or("missing --min-l1-age-blocks <u32>")?
                    .parse()
                    .map_err(|_| "invalid --min-l1-age-blocks u32")?;
            }
            "--allow-non-loopback" => {
                allow_non_loopback = true;
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }

    let admin_token = env::var(&admin_token_env).ok().filter(|s| !s.is_empty());
    let cfg = ForumRelayConfig {
        bind_addr,
        allow_non_loopback,
        data_dir,
        admin_token,
        max_rooms: DEFAULT_MAX_ROOMS,
        min_l1_age_blocks,
    };
    let server = ForumRelayServer::spawn(cfg)?;
    println!(
        "mastercoin-badge blind E2EE forum relay listening on http://{}",
        server.addr()
    );
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
        return ExitCode::FAILURE;
    }
    let res = match args[1].as_str() {
        "tiers" => {
            cmd_tiers();
            Ok(())
        }
        "demo-zk-badge" => cmd_demo_zk_badge(&args[2..]),
        "serve-forum" => cmd_serve_forum(&args[2..]),
        "-h" | "--help" | "help" => {
            usage();
            Ok(())
        }
        other => Err(format!("unknown subcommand '{other}'")),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
