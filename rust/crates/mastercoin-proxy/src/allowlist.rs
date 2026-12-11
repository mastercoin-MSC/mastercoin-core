//! Exact-match JSON-RPC method allowlist (`doc/mastercoin/OMNILAB-EVAL.md` §2(a)).
//!
//! No prefix rules (`omni_get*` / `omni_list*`) are ever permitted: wallet-scoped
//! methods such as `omni_getwalletbalances` and `gettransaction` are explicitly excluded.

use crate::config::KeyClass;

/// Exact-match read-only allowlist (23 methods).
pub const READ_ALLOWLIST: &[&str] = &[
    // Bitcoin Core chain & fee reads
    "getblockchaininfo",
    "getnetworkinfo",
    "getbestblockhash",
    "getblockhash",
    "getblockheader",
    "getblock",
    "getrawtransaction",
    "gettxout",
    "getmempoolinfo",
    "estimatesmartfee",
    // Omni Layer non-wallet reads
    "omni_getinfo",
    "omni_getproperty",
    "omni_listproperties",
    "omni_getbalance",
    "omni_getallbalancesforaddress",
    "omni_getallbalancesforid",
    "omni_gettransaction",
    "omni_getpayload",
    "omni_listtransactions",
    "omni_listblocktransactions",
    "omni_listblockstransactions",
    "omni_getactivations",
    "omni_getcurrentconsensushash",
];

/// Exact-match broadcast allowlist (2 methods, requires `Broadcast` key class).
pub const BROADCAST_ALLOWLIST: &[&str] = &["sendrawtransaction", "omni_sendrawtx"];

/// Classify an RPC method into its required key class, or `None` if disallowed.
pub fn classify_method(method: &str) -> Option<KeyClass> {
    if READ_ALLOWLIST.contains(&method) {
        Some(KeyClass::Read)
    } else if BROADCAST_ALLOWLIST.contains(&method) {
        Some(KeyClass::Broadcast)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exact_allowlist_and_wallet_exclusions() {
        assert_eq!(READ_ALLOWLIST.len(), 23);
        assert_eq!(BROADCAST_ALLOWLIST.len(), 2);

        // Included reads (including estimatesmartfee missing from stock proxy)
        assert_eq!(classify_method("estimatesmartfee"), Some(KeyClass::Read));
        assert_eq!(classify_method("omni_getbalance"), Some(KeyClass::Read));
        assert_eq!(
            classify_method("omni_getcurrentconsensushash"),
            Some(KeyClass::Read)
        );

        // Included broadcasts
        assert_eq!(
            classify_method("sendrawtransaction"),
            Some(KeyClass::Broadcast)
        );
        assert_eq!(classify_method("omni_sendrawtx"), Some(KeyClass::Broadcast));

        // Explicitly disallowed wallet / dangerous methods
        for forbidden in &[
            "omni_getwalletbalances",
            "omni_getwalletaddressbalances",
            "gettransaction",
            "omni_send",
            "omni_funded_send",
            "omni_sendissuancefixed",
            "sendtoaddress",
            "dumpprivkey",
            "stop",
            "omni_getfuturemethod",
        ] {
            assert_eq!(
                classify_method(forbidden),
                None,
                "method '{}' must NOT be allowlisted",
                forbidden
            );
        }
    }
}
