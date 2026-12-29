//! Zero-dependency Omni/Mastercoin wire protocol library.
//!
//! Shared foundation for `mastercoin-tx`, `mastercoin-proxy`, `mastercoin-shielded`,
//! and future standalone Rust indexers.

pub mod address;
pub mod base58;
pub mod bip39;
pub mod bonsai_sig;
pub mod ductor_anchor;
pub mod dust;
pub mod error;
pub mod hash;
pub mod hex;
pub mod payload;
pub mod payment_uri;
pub mod peg;
pub mod pq_hash;
pub mod qsb;
pub mod script;
pub mod single_use;
pub mod tx;
pub mod unified_addr;
pub mod uri;
pub mod vote;
pub mod vsize;
pub mod wallet_import;

pub use address::{Address, AddressKind, Network};
pub use bonsai_sig::{
    bonsai_hqk_auth_digest, bonsai_param_hash, verify_bonsai_signature, BonsaiKeypair,
    BonsaiProfile, BonsaiPublicKey, BonsaiSignature, BONSAI_AUTH_PATH_BYTES, BONSAI_FORS_A,
    BONSAI_FORS_BITS, BONSAI_FORS_K, BONSAI_FORS_SIG_BYTES, BONSAI_HT_LAYERS,
    BONSAI_HT_TOTAL_HEIGHT, BONSAI_LAYER_HEIGHTS, BONSAI_MAX_CTX_LEN, BONSAI_N, BONSAI_PK_BYTES,
    BONSAI_REGULAR_LIVE_HEIGHTS, BONSAI_SIG_BYTES, BONSAI_WOTS_CHAINS, BONSAI_WOTS_LAYER_BYTES,
    BONSAI_WOTS_TARGET_SUM, BONSAI_WOTS_W,
};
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
pub use uri::{
    MastercoinPaymentUri, PaymentRail, PaymentUriError, RecipientKind, UriNetwork,
    MAX_PAYMENT_URI_LEN, MAX_URI_LABEL_BYTES, MAX_URI_MEMO_BYTES, MAX_URI_RAILS,
};
pub use dust::{
    get_dust_threshold, omni_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
    DEFAULT_MIN_RELAY_TX_FEE_SAT_PER_KVB,
};
pub use error::WireError;
pub use hash::sha3_256;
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
pub use payment_uri::{
    encode_mastercoin_uri, parse_mastercoin_uri, parse_mastercoin_uri_for, Msc1UriError, PaymentUri,
    MAX_MSC1_PAYMENT_URI_LEN, MAX_RFQ_HEX_LEN, MIN_RFQ_HEX_LEN,
};
pub use unified_addr::{
    decode_unified_address, decode_unified_address_for, encode_unified_address,
    validate_pool_prototype_address, PoolPrototypeAddress, PoolPrototypeKind, PoolPrototypeNetwork,
    UnifiedAddress, UnifiedAddressError, UnifiedNetwork, UnifiedReceiver,
};
pub use vote::{
    network_tag, offchain_ballot_digest, proposal_id_from_hex, proposal_id_to_hex, McvtMessage,
    ProposalCreate, ProposalVote, FLAG_ALLOW_OFFCHAIN_BALLOTS, FLAG_INCLUDE_RESERVES,
    KNOWN_FLAGS_MASK, MAX_BPS, MAX_OPTIONS_COUNT, MAX_VOTE_WINDOW, MCVT_MAGIC, MCVT_VERSION,
    MIN_OPTIONS_COUNT, MIN_THRESHOLD_BPS, OFFCHAIN_BALLOT_DOMAIN, OPCODE_PROPOSAL_CREATE,
    OPCODE_PROPOSAL_VOTE, PROPOSAL_CREATE_LEN, PROPOSAL_VOTE_LEN,
};
pub use vsize::{estimate_vsize, fee_sats, op_return_output_size, InputType, OutputType};
