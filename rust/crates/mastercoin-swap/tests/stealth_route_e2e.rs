//! E2E & adversarial tests for Stealth Route edge-correlation defense (`stealth_route`).

use std::collections::HashSet;

use mastercoin_swap::stealth_route::{
    assess_edge_linkability, decompose_into_stealth_buckets, plan_stealth_route,
    LinkabilityRating, StealthMakerEndpoint, StealthRoutePolicy,
};
use mastercoin_wire::hash::sha256;

fn tor_maker(tag: &[u8], ch: char, min_t: u128, max_t: u128) -> StealthMakerEndpoint {
    StealthMakerEndpoint {
        maker_xonly_pk: sha256(tag),
        endpoint: format!("{}.onion:18900", ch.to_string().repeat(56)),
        min_tranche: min_t,
        max_tranche: max_t,
    }
}

#[test]
fn test_stealth_bucket_decomposition_exact_conservation_and_remainder_suppression() {
    // Swap 1,347.82 USDT (unit_base = 10 USDT = 10_000_000 atomic)
    let unit = 10_000_000u128;
    let total = 1_347_820_000u128;

    let d = decompose_into_stealth_buckets(total, unit, 12, true).unwrap();
    // Exact conservation invariant: routed + residual == total
    let sum: u128 = d.standard_tranches.iter().sum();
    assert_eq!(sum + d.unswapped_residual, total);
    // 1,340 USDT decomposes into 1000 + 200 + 100 + 20 + 20; 7.82 USDT stays unswapped locally!
    assert_eq!(
        d.standard_tranches,
        vec![
            1_000_000_000,
            200_000_000,
            100_000_000,
            20_000_000,
            20_000_000
        ]
    );
    assert_eq!(d.unswapped_residual, 7_820_000);
}

#[test]
fn test_stealth_route_multi_maker_diversity_jitter_isolation_and_adversarial_checks() {
    let makers = vec![
        tor_maker(b"maker-alpha", 'a', 10_000_000, 5_000_000_000),
        tor_maker(b"maker-beta", 'b', 10_000_000, 5_000_000_000),
        tor_maker(b"maker-gamma", 'c', 10_000_000, 5_000_000_000),
        // Clearnet Maker MUST be ignored under require_tor_v3_only = true!
        StealthMakerEndpoint {
            maker_xonly_pk: sha256(b"clearnet-spy"),
            endpoint: "93.184.216.34:18800".into(),
            min_tranche: 1,
            max_tranche: u128::MAX,
        },
    ];

    let policy = StealthRoutePolicy {
        unit_base: 10_000_000,
        max_tranches: 8,
        drop_unique_remainder: true,
        min_distinct_makers: 2,
        require_tor_v3_only: true,
        min_delay_secs: 60,
        max_delay_secs: 300,
    };

    let sched = plan_stealth_route(1_347_820_000, &makers, &policy).expect("plan stealth route");
    assert_eq!(sched.tranches.len(), 5);
    assert_eq!(sched.total_routed_amount + sched.unswapped_residual, 1_347_820_000);
    assert!(sched.distinct_makers_used >= 2);
    assert!(sched.total_span_secs >= 4 * 60 && sched.total_span_secs <= 4 * 300);

    // Every tranche gets a unique Tor RFC 1929 stream isolation token & strictly Tor v3 endpoint
    let mut iso_tokens = HashSet::new();
    let clearnet_pk = sha256(b"clearnet-spy");
    for (idx, t) in sched.tranches.iter().enumerate() {
        assert_ne!(t.maker_xonly_pk, clearnet_pk);
        assert!(t.maker_endpoint.ends_with(".onion:18900"));
        assert!(iso_tokens.insert(t.tor_isolation_token.clone()));
        if idx > 0 {
            let delta = t.scheduled_offset_secs - sched.tranches[idx - 1].scheduled_offset_secs;
            assert!((60..=300).contains(&delta));
        }
    }

    // Linkability audit rates this schedule Strong with zero warnings!
    let audit = assess_edge_linkability(&sched, policy.unit_base);
    assert_eq!(audit.rating, LinkabilityRating::Strong);
    assert!(audit.warnings.is_empty());

    // Adversarial: only 1 Tor Maker available MUST fail when min_distinct_makers == 2!
    let solo = vec![tor_maker(b"solo-maker", 'd', 10_000_000, 5_000_000_000)];
    assert!(plan_stealth_route(1_347_820_000, &solo, &policy).is_err());
}
