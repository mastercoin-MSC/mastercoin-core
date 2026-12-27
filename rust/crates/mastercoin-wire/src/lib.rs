//! Zero-dependency Omni/Mastercoin wire protocol library.
//!
//! Shared foundation for `mastercoin-tx`, `mastercoin-proxy`, `mastercoin-shielded`,
//! and future standalone Rust indexers.

pub mod address;
pub mod base58;
pub mod bip39;
pub mod ductor_anchor;
pub mod dust;
pub mod error;
pub mod hash;
pub mod hex;
pub mod payload;
pub mod peg;
pub mod pq_hash;
pub mod qsb;
pub mod script;
pub mod single_use;
pub mod tx;
pub mod universal_addr;
pub mod uri;
pub mod vote;
pub mod vsize;
pub mod wallet_import;

pub use address::{Address, AddressKind, Network};
pub use ductor_anchor::{
    ductor_merkle_leaf, ductor_merkle_node, ductor_merkle_path, ductor_merkle_path_root,
    ductor_merkle_root, ductor_merkle_split, ductor_profile_digest, is_canonical_chain_hash,
    verify_ductor_merkle_path, DuctorL1Anchor, DUCTOR_ANCHOR_LEN, DUCTOR_ANCHOR_MAGIC,
    DUCTOR_ANCHOR_VERSION, DUCTOR_BATCH_PROFILE_V1, DUCTOR_MERKLE_LEAF_PREFIX,
    DUCTOR_MERKLE_NODE_PREFIX, DUCTOR_SELECTIVE_PROFILE_V1, MAX_DUCTOR_WITNESS_WINDOW,
};
pub use wallet_import::{
    bip39_mnemonic_to_seed64, hmac_sha512, inspect_wallet_import, normalize_wallet_import, sha512,
    ImportedWalletFormat, NormalizedWalletImport, WalletImportInspection, MAX_WALLET_IMPORT_BYTES,
};
pub use universal_addr::{
    is_canonical_stark_pk_hash, select_best_conversion_route, AcceptedCurrencies,
    AcceptedCurrency, ConversionQuote, L1FallbackReceiver, RejectedQuote, RouteSelectionPolicy,
    SelectedConversionRoute, SelectedRouteKind, UniversalAddress, UniversalAddressError,
    UniversalNetwork, ACCEPTED_CURRENCY_VALID_MASK, MAX_BIP21_UNIVERSAL_URI_LEN,
    MAX_UNIVERSAL_ADDR_CHARS, UNIVERSAL_HRP_MAINNET, UNIVERSAL_HRP_REGTEST, UNIVERSAL_HRP_SIGNET,
    UNIVERSAL_HRP_TESTNET, UNIVERSAL_PAYLOAD_VERSION, UNIVERSAL_WITNESS_VERSION_CHAR_INDEX,
};
pub use uri::{
    MastercoinPaymentUri, PaymentRail, PaymentUriError, RecipientKind, UriNetwork,
    MAX_PAYMENT_URI_LEN, MAX_URI_LABEL_BYTES, MAX_URI_MEMO_BYTES, MAX_URI_RAILS,
};
pub use dust::{
    get_dust_threshold, omni_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
    DEFAULT_MIN_RELAY_TX_FEE_SAT_PER_KVB,
};
pub use error::WireError;
pub use payload::OmniPayload;
pub use peg::{BondWithdrawAction, PegConfig, PegMode, MAX_PEG_ORACLES, MIN_COVERAGE_BUFFER_BPS};
pub use pq_hash::{
    ct_eq_32, derive_psk_hybrid_key, hash_commit_256, mcqr_claim_digest,
    verify_hash_commit_256, verify_hash_merkle_signature, HashMerkleKeypair, HashMerkleSignature,
    McqrBinding, McqrScheme, WotsPlusPublicKey, WotsPlusSecretKey, WotsPlusSignature,
    MAX_HASH_MERKLE_HEIGHT, MCQR_ANYDATA_LEN, MCQR_MAGIC, MCQR_VERSION, MIN_HASH_MERKLE_HEIGHT,
    WOTS_LEN, WOTS_SIG_BYTES,
};
pub use qsb::{decode_qsb_address, encode_qsb_address, recognize_qsb_bare, QsbRecognition};
pub use script::{
    extract_tx_omni_class_c_payload, msc1_checkpoint_script, omni_class_c_script,
    parse_msc1_checkpoint_script, parse_omni_class_c_script, parse_op_return_pushes,
    MAX_OMNI_CLASS_C_PAYLOAD, MAX_OP_RETURN_RELAY, MSC1_CHECKPOINT_MARKER, OMNI_MARKER,
};
pub use single_use::{
    parse_txid_hex_lowercase, parse_vout_canonical, CanonicalDepositKey, CanonicalOutpoint,
    NoncePoint33, SingleUseStore, WotsLeafKey, WotsLeafPinSet, MAX_SINGLE_USE_STORE_BYTES,
    MAX_WOTS_LEAF_PINS,
};
pub use tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE, MAX_MONEY_SATS, MAX_SERIALIZED_SIZE};
pub use vote::{
    network_tag, offchain_ballot_digest, proposal_id_from_hex, proposal_id_to_hex, McvtMessage,
    ProposalCreate, ProposalVote, FLAG_ALLOW_OFFCHAIN_BALLOTS, FLAG_INCLUDE_RESERVES,
    KNOWN_FLAGS_MASK, MAX_BPS, MAX_OPTIONS_COUNT, MAX_VOTE_WINDOW, MCVT_MAGIC, MCVT_VERSION,
    MIN_OPTIONS_COUNT, MIN_THRESHOLD_BPS, OFFCHAIN_BALLOT_DOMAIN, OPCODE_PROPOSAL_CREATE,
    OPCODE_PROPOSAL_VOTE, PROPOSAL_CREATE_LEN, PROPOSAL_VOTE_LEN,
};
pub use vsize::{estimate_vsize, fee_sats, op_return_output_size, InputType, OutputType};
