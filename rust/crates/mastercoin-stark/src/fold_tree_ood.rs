//! Clean, self-contained in-circuit `OOD_REPLAY` (`R_OOD`, rows `15207..15832`),
//! `PERIODIC_AT_ZETA` (`R_PER`, rows `15832..16344`), and `R_FINAL_OOD` verifier
//! circuits for `InnerVerifierAir` in `fold_tree.rs`.
//!
//! Evaluates all 448 `BatchTransferAir` constraints directly in `EF5` from the
//! `S_open_pre -> S_open_post`-bound `claimed_openings` stream (matching
//! `verifier_ood_eval::eval_batch_transfer_ood_at_selectors` bit-for-bit, with
//! zero Schwartz-Zippel assumptions and strictly `log_q == 2`).

use crate::air::{round_constants, LinearLayers, W};
use crate::batch_air::P_STMT8;
use crate::config::{Challenge, Val};
use crate::digest::split_u64_be;
use crate::ext5_air::{
    basis_to_challenge, challenge_to_basis, ext5_add, ext5_mul, ext5_scale_base, ext5_sub,
};
use crate::fold_tree::{
    ext5_mul_x_pow, C_ALPHA, C_OOD_A, C_OOD_ALPHA_2, C_OOD_ALPHA_21, C_OOD_ALPHA_258,
    C_OOD_ALPHA_282, C_OOD_ALPHA_324, C_OOD_ALPHA_348, C_OOD_ALPHA_395, C_OOD_ALPHA_396,
    C_OOD_ALPHA_443, C_OOD_ALPHA_444, C_OOD_ALPHA_INV, C_OOD_ALPHA_POW, C_OOD_ALPHA_P_AUX,
    C_OOD_APOW_N, C_OOD_A_INV15, C_OOD_A_INV2, C_OOD_B, C_OOD_CLAIMS, C_OOD_COEFF_STASH,
    C_OOD_CONST_C, C_OOD_CUR_EF, C_OOD_EF_PART, C_OOD_EV_ACC, C_OOD_EV_ACC2, C_OOD_EXT,
    C_OOD_FO_TAIL, C_OOD_NS_HEAD, C_OOD_NS_TAIL, C_OOD_PH, C_OOD_P_X3, C_OOD_Q_CUR, C_OOD_Q_ZETA,
    C_OOD_S8_APOW, C_OOD_SIDE, C_OOD_TMP, C_OOD_TMP2, C_OOD_ZPS, C_PER_ACC_MISC,
    C_PER_COEFFS, C_PER_COEFF_BO, C_PER_COEFF_CR, C_PER_DUMMY, C_PER_STASH_FINAL, C_PER_WORK,
    C_RATE, C_ST, INNER_VERIFIER_WIDTH, PER_LINEAR_PCOLS, PP_ABS_MASK, PP_AUX_POWS2, PP_FINAL_OOD,
    PP_HOLD_PER, PP_PER_FIRST, PP_PER_LAST, PP_PER_ROW, PP_PER_STEP, PP_PH, PP_PIN_MASK,
    PP_PIN_VAL, R_AUX_POWS2, R_FINAL_OOD, R_OOD, R_PER,
};
use crate::params::{
    OP_TAG_MERKLE_NODE, OP_TAG_NOTE, OP_TAG_NULLIFIER, OP_TAG_PK, PROTO_0, PROTO_1,
};
use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateDeltaMode, PrivateTransferStatement, BABY_BEAR_P,
};
use p3_air::AirBuilder;
use p3_field::{Dup, Field, PrimeCharacteristicRing};
use p3_poseidon2::GenericPoseidon2LinearLayers;

// Periodic column offsets allocated in `fold_tree.rs` starting at `PP_OOD_BASE`:
pub(crate) const PP_OOD_BASE: usize = 188;
pub(crate) const PP_OOD_HOLD_STREAM: usize = PP_OOD_BASE; // 1 on R_OOD..R_OOD+624
pub(crate) const PP_OOD_EF_ROW: usize = PP_OOD_BASE + 1; // 1 on ph0..ph3 of R_OOD
pub(crate) const PP_OOD_S13_INIT: usize = PP_OOD_BASE + 2; // s==13 ph==2
pub(crate) const PP_OOD_B0: usize = PP_OOD_BASE + 3; // [5] basis start of sl=0
pub(crate) const PP_OOD_SPLIT: usize = PP_OOD_BASE + 8; // [4] one-hot sl completing an EF5
pub(crate) const PP_OOD_NO_COMP: usize = PP_OOD_BASE + 12; // 1 when no EF5 completes on ph0..ph3
pub(crate) const PP_OOD_LOAD_ST: usize = PP_OOD_BASE + 13; // e=10..34
pub(crate) const PP_OOD_RNG_BIT: usize = PP_OOD_BASE + 14; // e=10..26
pub(crate) const PP_OOD_RNG_W: usize = PP_OOD_BASE + 15; // 2^{e-10}
pub(crate) const PP_OOD_FA_X3: usize = PP_OOD_BASE + 16; // e=34..58
pub(crate) const PP_OOD_FA_AP: usize = PP_OOD_BASE + 17; // e=58..82
pub(crate) const PP_OOD_EXT_A: usize = PP_OOD_BASE + 18; // e=81 and e=129 (applies ext_lin to shifted OOD_A!)
pub(crate) const PP_OOD_P_X3: usize = PP_OOD_BASE + 19; // e=34+2r
pub(crate) const PP_OOD_P_POST: usize = PP_OOD_BASE + 20; // e=34+2r+1
pub(crate) const PP_OOD_RC: usize = PP_OOD_BASE + 21; // [4] round constants
pub(crate) const PP_OOD_FB_Y3: usize = PP_OOD_BASE + 25; // e=82..106
pub(crate) const PP_OOD_FB_Y6: usize = PP_OOD_BASE + 26; // e=106..130
pub(crate) const PP_OOD_LOAD_SIDE: usize = PP_OOD_BASE + 27; // e=130..152, 154..158 (26 elems)
pub(crate) const PP_OOD_TRANS_ST: usize = PP_OOD_BASE + 28; // e=163..187
pub(crate) const PP_OOD_LOAD_NS_H: usize = PP_OOD_BASE + 29; // e=283..299
pub(crate) const PP_OOD_LOAD_NS_T: usize = PP_OOD_BASE + 30; // e=299..301, 307..311
pub(crate) const PP_OOD_Q_B: usize = PP_OOD_BASE + 31; // [5] basis b=0..5 for quotient chunks
pub(crate) const PP_OOD_Q_ZPS: usize = PP_OOD_BASE + 36; // [8] chunk idx on b=4
pub(crate) const PP_OOD_HOLD_A: usize = PP_OOD_BASE + 44;
pub(crate) const PP_OOD_HOLD_B: usize = PP_OOD_BASE + 45;
pub(crate) const PP_OOD_HOLD_SIDE: usize = PP_OOD_BASE + 46;
pub(crate) const PP_OOD_HOLD_NS_H: usize = PP_OOD_BASE + 47;
pub(crate) const PP_OOD_HOLD_NS_T: usize = PP_OOD_BASE + 48;
pub(crate) const PP_OOD_HOLD_EV: usize = PP_OOD_BASE + 49; // holds acc_full/full_ch/ph2/ph2_ch when not updated
pub(crate) const PP_OOD_HOLD_Q: usize = PP_OOD_BASE + 50; // holds q_cur/q_zeta
pub(crate) const PP_OOD_INIT_ALL: usize = PP_OOD_BASE + 51; // row R_OOD
// P38 control flags (rows R_OOD+490..R_OOD+615):
pub(crate) const PP_P38_BOOLEANS: usize = PP_OOD_BASE + 52; // +490 (m=189,190)
pub(crate) const PP_P38_KEEP_AB: usize = PP_OOD_BASE + 53; // +491..+499 (j=0..8)
pub(crate) const PP_P38_KEEP_DA: usize = PP_OOD_BASE + 54; // +499 (keep_dummy, keep_acc[0])
pub(crate) const PP_P38_KEEP_A12: usize = PP_OOD_BASE + 55; // +500 (keep_acc[1,2])
pub(crate) const PP_P38_KEEP_A3: usize = PP_OOD_BASE + 56; // +501 (keep_acc[3])
pub(crate) const PP_P38_RNG_BOOL: usize = PP_OOD_BASE + 57; // +502 (m=212..228 -> COEFF_RG[0..4])
pub(crate) const PP_P38_RG01: usize = PP_OOD_BASE + 58; // +503 (m=228,229)
pub(crate) const PP_P38_RG23: usize = PP_OOD_BASE + 59; // +504 (m=230,231)
pub(crate) const PP_P38_SETUP_ST: usize = PP_OOD_BASE + 60; // [6] pk, n1i, n1o, n2, nf, merk
pub(crate) const PP_P38_ROT2_ST: usize = PP_OOD_BASE + 66; // [6] 12 rows each rotating OOD_B & OOD_EXT by 2
pub(crate) const PP_P38_N1I_AUX: usize = PP_OOD_BASE + 72; // +531..+535 (4 rows)
pub(crate) const PP_P38_N1O_AUX: usize = PP_OOD_BASE + 73; // +548..+550 (2 rows)
pub(crate) const PP_P38_NF_B: usize = PP_OOD_BASE + 74; // +563..+567 (4 rows)
pub(crate) const PP_P38_MERK_F: usize = PP_OOD_BASE + 75; // +580..+584 (4 rows)
pub(crate) const PP_P38_LOAD_A: usize = PP_OOD_BASE + 76; // +584..+588 (4 rows)
pub(crate) const PP_P38_BIND_ROOT: usize = PP_OOD_BASE + 77; // +601..+605 (4 rows)
pub(crate) const PP_P38_SEED: usize = PP_OOD_BASE + 78; // +605..+607 (2 rows)
pub(crate) const PP_P38_CONS_BIT: usize = PP_OOD_BASE + 79; // +607..+613 (6 rows)
pub(crate) const PP_P38_CONS_LIMB: usize = PP_OOD_BASE + 80; // +613..+615 (2 rows)
pub(crate) const PP_P38_PAIR_IDX: usize = PP_OOD_BASE + 82; // [8] one-hot pair 0..8 inside 2-per-row blocks
pub(crate) const PP_P38_APOW_START: usize = PP_OOD_BASE + 90; // [5] fa_x3, fa_ap, fb_y3, fb_y6, trans_st
pub(crate) const PP_OOD_HOLD_STASH: usize = PP_OOD_BASE + 95; // R_OOD+615..R_FINAL_OOD
pub(crate) const PP_OOD_COPY_COEFFS: usize = PP_OOD_BASE + 96; // R_PER (copies stash -> C_PER_COEFFS)
pub(crate) const PP_OOD_A_HOLD_ALL: usize = PP_OOD_BASE + 97; // holds OOD_A[0..8] on R_OOD+296..+624
pub(crate) const PP_OOD_P_X3_HOLD: usize = PP_OOD_BASE + 98; // holds C_OOD_P_X3 on e=34+2r -> e=34+2r+1
pub(crate) const PP_OOD_HOLD_APOW: usize = PP_OOD_BASE + 99;
pub(crate) const PP_OOD_HOLD_APOW_P: usize = PP_OOD_BASE + 100;
pub(crate) const PP_OOD_HOLD_RB: usize = PP_OOD_BASE + 101;
pub(crate) const PP_OOD_DUMMY_COPY: usize = PP_OOD_BASE + 102; // row R_OOD+P38_END
pub(crate) const PP_OOD_PRC: usize = PP_OOD_BASE + 103; // separate partial round constant (avoids FA_X3 collision!)
pub(crate) const PP_P38_EXT_ROT: usize = PP_OOD_BASE + 104; // 1 on rot2 rows except N1I_ROT+11 (avoids N1I_AUX overwrite!)
pub(crate) const PP_OOD_FO_SAVE: usize = PP_OOD_BASE + 105; // row R_OOD+445: saves full_out[8..24] -> C_OOD_FO_TAIL
pub(crate) const PP_OOD_FO_HOLD: usize = PP_OOD_BASE + 106; // R_OOD+446..R_OOD+551
pub(crate) const PP_OOD_END: usize = PP_OOD_BASE + 107; // 295

// Fixed row indices inside `R_OOD`:
const P38_START: usize = 490;
const P38_KEEP_AB: usize = 491; // 8 rows: 491..499
const P38_KEEP_DA: usize = 499;
const P38_KEEP_A12: usize = 500;
const P38_KEEP_A3: usize = 501;
const P38_RNG_BOOL: usize = 502;
const P38_RG01: usize = 503;
const P38_RG23: usize = 504;
const P38_PK_SETUP: usize = 505;
const P38_PK_ROT: usize = 506; // 12 rows: 506..518
const P38_N1I_SETUP: usize = 518;
const P38_N1I_ROT: usize = 519; // 12 rows: 519..531
const P38_N1I_AUX: usize = 531; // 4 rows: 531..535
const P38_N1O_SETUP: usize = 535;
const P38_N1O_ROT: usize = 536; // 12 rows: 536..548
const P38_N1O_AUX: usize = 548; // 2 rows: 548..550
const P38_N2_SETUP: usize = 550;
const P38_N2_ROT: usize = 551; // 12 rows: 551..563
const P38_NF_B: usize = 563; // 4 rows: 563..567
const P38_NF_SETUP: usize = 567;
const P38_NF_ROT: usize = 568; // 12 rows: 568..580
const P38_MERK_F: usize = 580; // 4 rows: 580..584
const P38_LOAD_A: usize = 584; // 4 rows: 584..588
const P38_MERK_SETUP: usize = 588;
const P38_MERK_ROT: usize = 589; // 12 rows: 589..601
const P38_BIND_ROOT: usize = 601; // 4 rows: 601..605
const P38_SEED: usize = 605; // 2 rows: 605..607
const P38_CONS_BIT: usize = 607; // 6 rows: 607..613
const P38_CONS_LIMB: usize = 613; // 2 rows: 613..615
const P38_END: usize = 615;
const _: () = assert!(P38_END < 624);

// Bucket indices inside `C_OOD_COEFF_STASH` (20 EF5 slots):
const B_KEEP_A: usize = 0;
const B_KEEP_B: usize = 1;
const B_KEEP_DUMMY: usize = 2;
const B_KEEP_ACC: usize = 3;
const B_RG0: usize = 4;
const B_RG1: usize = 5;
const B_RG2: usize = 6;
const B_RG3: usize = 7;
const B_NX_PK: usize = 8;
const B_NX_N1I: usize = 9;
const B_NX_N1O: usize = 10;
const B_NX_N2: usize = 11;
const B_NX_NF: usize = 12;
const B_NX_MERK_FIRST: usize = 13;
const B_EV_LOAD_A_OUT: usize = 14;
const B_NX_MERK: usize = 15;
const B_EV_SEED: usize = 16;
const B_EV_CONS: usize = 17;
const B_BO: usize = 18;
const B_CR: usize = 19;

// Fixed row map of `e = 0..396` completion in `R_OOD`:
struct CompInfo {
    e: usize,
    sl: usize,
}

fn ood_comp_map() -> [Option<CompInfo>; 625] {
    let mut map: [Option<CompInfo>; 625] = core::array::from_fn(|_| None);
    for s in 13..138usize {
        for ph in 0..4usize {
            let rr = (s - 13) * 5 + ph;
            for sl in 0..4usize {
                let lane = ph * 4 + sl;
                let gv = if s == 13 {
                    if lane >= 11 { Some(lane - 11) } else { None }
                } else if s <= 136 {
                    Some(5 + (s - 14) * 16 + lane)
                } else if lane < 7 {
                    Some(1973 + lane)
                } else {
                    None
                };
                if let Some(g) = gv {
                    if g % 5 == 4 {
                        assert!(map[rr].is_none());
                        map[rr] = Some(CompInfo { e: g / 5, sl });
                    }
                }
            }
        }
    }
    map
}

fn delta_words(stmt: &PrivateTransferStatement) -> [Val; 4] {
    let be = split_u64_be(stmt.delta_amount);
    core::array::from_fn(|k| {
        let limb = be[3 - k];
        Val::new(match stmt.mode {
            PrivateDeltaMode::Shield => limb,
            PrivateDeltaMode::Unshield => {
                if limb == 0 {
                    0
                } else {
                    BABY_BEAR_P - limb
                }
            }
            PrivateDeltaMode::Transfer => 0,
        })
    })
}

pub(crate) fn fill_ood_periodic(
    cols: &mut [Vec<Val>],
    slot_offset: usize,
    statement: &PrivateTransferStatement,
) {
    let constants = round_constants();
    let begin = constants.beginning_full_round_constants();
    let end = constants.ending_full_round_constants();
    let prc = constants.partial_round_constants();
    let cmap = ood_comp_map();
    let r_ood = slot_offset + R_OOD;
    let r_per = slot_offset + R_PER;
    let r_final_ood = slot_offset + R_FINAL_OOD;

    cols[PP_OOD_INIT_ALL][r_ood] = Val::ONE;
    for rr in 0..625usize {
        let r = r_ood + rr;
        let s = 13 + rr / 5;
        let ph = rr % 5;
        if rr + 1 < 625 {
            cols[PP_OOD_HOLD_STREAM][r] = Val::ONE;
        }
        let mut hold_a = true;
        let mut hold_b = true;
        let mut hold_side = true;
        let mut hold_ns_h = true;
        let mut hold_ns_t = true;
        let mut hold_q = true;
        let mut hold_ev = true;
        let mut hold_rb = true;
        let mut hold_apow = true;
        let mut hold_apow_p = true;

        if ph < 4 {
            cols[PP_OOD_EF_ROW][r] = Val::ONE;
            let mut b0 = None;
            if s == 13 && ph == 2 {
                cols[PP_OOD_S13_INIT][r] = Val::ONE;
            } else {
                for sl in 0..4usize {
                    let lane = ph * 4 + sl;
                    let gv = if s == 13 {
                        if lane >= 11 { Some(lane - 11) } else { None }
                    } else if s <= 136 {
                        Some(5 + (s - 14) * 16 + lane)
                    } else if lane < 7 {
                        Some(1973 + lane)
                    } else {
                        None
                    };
                    if let Some(g) = gv {
                        if b0.is_none() {
                            b0 = Some((g % 5 + 5 - sl % 5) % 5);
                        }
                    }
                }
            }
            if let Some(b) = b0 {
                cols[PP_OOD_B0 + b][r] = Val::ONE;
            }
            if let Some(ref c) = cmap[rr] {
                cols[PP_OOD_SPLIT + c.sl][r] = Val::ONE;
                let e = c.e;
                if (10..34).contains(&e) {
                    cols[PP_OOD_LOAD_ST][r] = Val::ONE;
                    hold_a = false;
                    hold_b = false;
                    if e < 26 {
                        cols[PP_OOD_RNG_BIT][r] = Val::ONE;
                        cols[PP_OOD_RNG_W][r] = Val::new(1u32 << (e - 10));
                        hold_rb = false;
                    }
                } else if (34..58).contains(&e) {
                    let j = e - 34;
                    cols[PP_OOD_FA_X3][r] = Val::ONE;
                    cols[PP_OOD_RC][r] = begin[0][j];
                    cols[PP_OOD_RC + 1][r] = begin[2][j];
                    cols[PP_OOD_RC + 2][r] = end[0][j];
                    cols[PP_OOD_RC + 3][r] = end[2][j];
                    hold_a = false;
                    hold_ev = false;
                    hold_apow = false;
                    if j == 0 { cols[PP_P38_APOW_START][r] = Val::ONE; }
                } else if (58..82).contains(&e) {
                    let j = e - 58;
                    cols[PP_OOD_FA_AP][r] = Val::ONE;
                    hold_a = false;
                    hold_ev = false;
                    hold_apow = false;
                    if j == 0 { cols[PP_P38_APOW_START + 1][r] = Val::ONE; }
                    if e == 81 { cols[PP_OOD_EXT_A][r] = Val::ONE; }
                } else if (82..106).contains(&e) {
                    let j = e - 82;
                    cols[PP_OOD_FB_Y3][r] = Val::ONE;
                    cols[PP_OOD_RC][r] = begin[1][j];
                    cols[PP_OOD_RC + 1][r] = begin[3][j];
                    cols[PP_OOD_RC + 2][r] = end[1][j];
                    cols[PP_OOD_RC + 3][r] = end[3][j];
                    hold_a = false;
                    hold_side = false;
                    hold_ev = false;
                    hold_apow = false;
                    if j == 0 { cols[PP_P38_APOW_START + 2][r] = Val::ONE; }
                } else if (106..130).contains(&e) {
                    let j = e - 106;
                    cols[PP_OOD_FB_Y6][r] = Val::ONE;
                    hold_a = false;
                    hold_side = false;
                    hold_ev = false;
                    hold_apow = false;
                    if j == 0 { cols[PP_P38_APOW_START + 3][r] = Val::ONE; }
                    if e == 129 { cols[PP_OOD_EXT_A][r] = Val::ONE; }
                } else if (130..152).contains(&e) || (154..158).contains(&e) {
                    cols[PP_OOD_LOAD_SIDE][r] = Val::ONE;
                    hold_side = false;
                } else if (163..187).contains(&e) {
                    cols[PP_OOD_TRANS_ST][r] = Val::ONE;
                    hold_a = false;
                    hold_b = false;
                    hold_ev = false;
                    hold_apow = false;
                    hold_apow_p = false;
                    if e == 163 { cols[PP_P38_APOW_START + 4][r] = Val::ONE; }
                } else if (283..299).contains(&e) {
                    cols[PP_OOD_LOAD_NS_H][r] = Val::ONE;
                    hold_ns_h = false;
                } else if (299..301).contains(&e) || (307..311).contains(&e) {
                    cols[PP_OOD_LOAD_NS_T][r] = Val::ONE;
                    hold_ns_t = false;
                } else if (316..396).contains(&e) {
                    let rel = e - 316;
                    let chunk = rel / 10;
                    let b = rel % 10;
                    if b < 5 {
                        cols[PP_OOD_Q_B + b][r] = Val::ONE;
                        hold_q = false;
                        if b == 4 {
                            cols[PP_OOD_Q_ZPS + chunk][r] = Val::ONE;
                        }
                    }
                }
                if (34..76).contains(&e) {
                    let rel = e - 34;
                    if rel % 2 == 0 {
                        cols[PP_OOD_P_X3][r] = Val::ONE;
                    } else {
                        let pr = rel / 2;
                        cols[PP_OOD_P_POST][r] = Val::ONE;
                        cols[PP_OOD_PRC][r] = prc[pr];
                        hold_b = false;
                        hold_ev = false;
                        hold_apow_p = false;
                    }
                }
            } else {
                cols[PP_OOD_NO_COMP][r] = Val::ONE;
            }
        }
        // P38 overwrites `hold_b` and `hold_apow` on its active rows!
        if (P38_PK_ROT..P38_PK_ROT + 12).contains(&rr)
            || (P38_N1I_ROT..P38_N1I_ROT + 12).contains(&rr)
            || (P38_N1O_ROT..P38_N1O_ROT + 12).contains(&rr)
            || (P38_N2_ROT..P38_N2_ROT + 12).contains(&rr)
            || (P38_NF_ROT..P38_NF_ROT + 12).contains(&rr)
            || (P38_MERK_ROT..P38_MERK_ROT + 12).contains(&rr)
        {
            hold_b = false;
        }
        if (P38_START..P38_END).contains(&rr)
            && rr != P38_PK_SETUP
            && rr != P38_N1I_SETUP
            && rr != P38_N1O_SETUP
            && rr != P38_N2_SETUP
            && rr != P38_NF_SETUP
            && rr != P38_MERK_SETUP
        {
            hold_apow = false;
        }
        if rr + 1 < 625 {
            if hold_a && rr < 296 { cols[PP_OOD_HOLD_A][r] = Val::ONE; }
            if rr >= 296 && rr < 624 { cols[PP_OOD_A_HOLD_ALL][r] = Val::ONE; }
            if hold_b { cols[PP_OOD_HOLD_B][r] = Val::ONE; }
            if hold_side { cols[PP_OOD_HOLD_SIDE][r] = Val::ONE; }
            if hold_ns_h && rr >= 446 && rr < P38_END - 1 { cols[PP_OOD_HOLD_NS_H][r] = Val::ONE; }
            if hold_ns_t { cols[PP_OOD_HOLD_NS_T][r] = Val::ONE; }
            if hold_q { cols[PP_OOD_HOLD_Q][r] = Val::ONE; }
            if hold_ev { cols[PP_OOD_HOLD_EV][r] = Val::ONE; }
            if hold_rb { cols[PP_OOD_HOLD_RB][r] = Val::ONE; }
            if hold_apow && rr < P38_END - 1 { cols[PP_OOD_HOLD_APOW][r] = Val::ONE; }
            if hold_apow_p && rr < P38_END - 1 { cols[PP_OOD_HOLD_APOW_P][r] = Val::ONE; }
        }
    }
    // Second pass: clear hold_apow / hold_apow_p right before any `PP_P38_APOW_START` or `P38_START`.
    for rr in 0..624usize {
        let r = r_ood + rr;
        let nxt_is_start = cols[PP_P38_APOW_START][r + 1] == Val::ONE
            || cols[PP_P38_APOW_START + 1][r + 1] == Val::ONE
            || cols[PP_P38_APOW_START + 2][r + 1] == Val::ONE
            || cols[PP_P38_APOW_START + 3][r + 1] == Val::ONE
            || cols[PP_P38_APOW_START + 4][r + 1] == Val::ONE
            || rr + 1 == P38_START;
        if nxt_is_start {
            cols[PP_OOD_HOLD_APOW][r] = Val::ZERO;
            if cols[PP_P38_APOW_START][r + 1] == Val::ONE
                || cols[PP_P38_APOW_START + 4][r + 1] == Val::ONE
                || rr + 1 == P38_START
            {
                cols[PP_OOD_HOLD_APOW_P][r] = Val::ZERO;
            }
        }
        if (57..122).contains(&rr) && cols[PP_OOD_P_X3][r + 1] == Val::ZERO {
            cols[PP_OOD_P_X3_HOLD][r] = Val::ONE;
        }
    }

    // P38 flags (rows r_ood+490..+615):
    cols[PP_P38_BOOLEANS][r_ood + P38_START] = Val::ONE;
    for j in 0..8 {
        cols[PP_P38_KEEP_AB][r_ood + P38_KEEP_AB + j] = Val::ONE;
        cols[PP_P38_PAIR_IDX + j][r_ood + P38_KEEP_AB + j] = Val::ONE;
    }
    cols[PP_P38_KEEP_DA][r_ood + P38_KEEP_DA] = Val::ONE;
    cols[PP_P38_KEEP_A12][r_ood + P38_KEEP_A12] = Val::ONE;
    cols[PP_P38_KEEP_A3][r_ood + P38_KEEP_A3] = Val::ONE;
    cols[PP_P38_RNG_BOOL][r_ood + P38_RNG_BOOL] = Val::ONE;
    cols[PP_P38_RG01][r_ood + P38_RG01] = Val::ONE;
    cols[PP_P38_RG23][r_ood + P38_RG23] = Val::ONE;
    let setups = [P38_PK_SETUP, P38_N1I_SETUP, P38_N1O_SETUP, P38_N2_SETUP, P38_NF_SETUP, P38_MERK_SETUP];
    let rots = [P38_PK_ROT, P38_N1I_ROT, P38_N1O_ROT, P38_N2_ROT, P38_NF_ROT, P38_MERK_ROT];
    for idx in 0..6 {
        cols[PP_P38_SETUP_ST + idx][r_ood + setups[idx]] = Val::ONE;
        for k in 0..12 {
            cols[PP_P38_ROT2_ST + idx][r_ood + rots[idx] + k] = Val::ONE;
            if k < 11 {
                cols[PP_P38_EXT_ROT][r_ood + rots[idx] + k] = Val::ONE;
            }
        }
    }
    // Statement-dependent P38 constants (`asset_hi/lo` on N1I/N1O setup, `delta_words` on SEED rows).
    // `PP_PIN_MASK[0..16]` is zero for all `s in 14..=136` (`rr in 490..615`), so `PP_PIN_VAL[0..2]`
    // is completely disjoint from sponge pinning here.
    let ahi = Val::new((statement.asset >> 16) & 0xFFFF);
    let alo = Val::new(statement.asset & 0xFFFF);
    for rr_setup in [P38_N1I_SETUP, P38_N1O_SETUP] {
        debug_assert_eq!(cols[PP_PIN_MASK][r_ood + rr_setup], Val::ZERO);
        debug_assert_eq!(cols[PP_PIN_MASK + 1][r_ood + rr_setup], Val::ZERO);
        cols[PP_PIN_VAL][r_ood + rr_setup] = ahi;
        cols[PP_PIN_VAL + 1][r_ood + rr_setup] = alo;
    }
    let dcs = delta_words(statement);
    for k in 0..2 {
        debug_assert_eq!(cols[PP_PIN_MASK][r_ood + P38_SEED + k], Val::ZERO);
        debug_assert_eq!(cols[PP_PIN_MASK + 1][r_ood + P38_SEED + k], Val::ZERO);
        cols[PP_PIN_VAL][r_ood + P38_SEED + k] = dcs[2 * k];
        cols[PP_PIN_VAL + 1][r_ood + P38_SEED + k] = dcs[2 * k + 1];
    }
    cols[PP_OOD_FO_SAVE][r_ood + 445] = Val::ONE;
    for rr in 446..P38_N2_SETUP {
        cols[PP_OOD_FO_HOLD][r_ood + rr] = Val::ONE;
    }
    for k in 0..4 {
        cols[PP_P38_N1I_AUX][r_ood + P38_N1I_AUX + k] = Val::ONE;
        cols[PP_P38_PAIR_IDX + k][r_ood + P38_N1I_AUX + k] = Val::ONE;
        cols[PP_P38_NF_B][r_ood + P38_NF_B + k] = Val::ONE;
        cols[PP_P38_PAIR_IDX + k][r_ood + P38_NF_B + k] = Val::ONE;
        cols[PP_P38_MERK_F][r_ood + P38_MERK_F + k] = Val::ONE;
        cols[PP_P38_PAIR_IDX + k][r_ood + P38_MERK_F + k] = Val::ONE;
        cols[PP_P38_LOAD_A][r_ood + P38_LOAD_A + k] = Val::ONE;
        cols[PP_P38_PAIR_IDX + k][r_ood + P38_LOAD_A + k] = Val::ONE;
        cols[PP_P38_BIND_ROOT][r_ood + P38_BIND_ROOT + k] = Val::ONE;
        cols[PP_P38_PAIR_IDX + k][r_ood + P38_BIND_ROOT + k] = Val::ONE;
    }
    for k in 0..2 {
        cols[PP_P38_N1O_AUX][r_ood + P38_N1O_AUX + k] = Val::ONE;
        cols[PP_P38_PAIR_IDX + k][r_ood + P38_N1O_AUX + k] = Val::ONE;
        cols[PP_P38_SEED][r_ood + P38_SEED + k] = Val::ONE;
        cols[PP_P38_PAIR_IDX + k][r_ood + P38_SEED + k] = Val::ONE;
        cols[PP_P38_CONS_LIMB][r_ood + P38_CONS_LIMB + k] = Val::ONE;
        cols[PP_P38_PAIR_IDX + k][r_ood + P38_CONS_LIMB + k] = Val::ONE;
    }
    for k in 0..6 {
        cols[PP_P38_CONS_BIT][r_ood + P38_CONS_BIT + k] = Val::ONE;
        cols[PP_P38_PAIR_IDX + k][r_ood + P38_CONS_BIT + k] = Val::ONE;
    }
    cols[PP_OOD_DUMMY_COPY][r_ood + P38_END] = Val::ONE;
    for r in r_ood + P38_END..r_final_ood {
        cols[PP_OOD_HOLD_STASH][r] = Val::ONE;
    }
    for r in r_per..=r_final_ood {
        cols[PP_OOD_COPY_COEFFS][r] = Val::ONE;
    }
}

type E<AB> = <AB as AirBuilder>::Expr;

fn ef_slice<AB: AirBuilder<F = Val>>(src: &[AB::Var], base: usize) -> [E<AB>; 5] {
    core::array::from_fn(|j| src[base + j].dup().into())
}

fn ef_const<AB: AirBuilder<F = Val>>(x: Val) -> [E<AB>; 5] {
    [E::<AB>::from(x), E::<AB>::ZERO, E::<AB>::ZERO, E::<AB>::ZERO, E::<AB>::ZERO]
}

fn ext_lin_ef24<E: PrimeCharacteristicRing + Clone>(arr: &mut [[E; 5]; W]) {
    for c in 0..5 {
        let mut lane: [E; W] = core::array::from_fn(|j| arr[j][c].clone());
        LinearLayers::external_linear_layer(&mut lane);
        for j in 0..W {
            arr[j][c] = lane[j].clone();
        }
    }
}

fn int_lin_ef24<E: PrimeCharacteristicRing + Clone>(arr: &mut [[E; 5]; W]) {
    for c in 0..5 {
        let mut lane: [E; W] = core::array::from_fn(|j| arr[j][c].clone());
        LinearLayers::internal_linear_layer(&mut lane);
        for j in 0..W {
            arr[j][c] = lane[j].clone();
        }
    }
}

fn assert_ef_eq<AB: AirBuilder<F = Val>>(builder: &mut AB, sel: E<AB>, a: &[E<AB>; 5], b: &[E<AB>; 5]) {
    for c in 0..5 {
        builder.assert_zero(sel.clone() * (a[c].clone() - b[c].clone()));
    }
}

fn assert_ef_eq_trans<AB: AirBuilder<F = Val>>(builder: &mut AB, sel: E<AB>, a: &[E<AB>; 5], b: &[E<AB>; 5]) {
    for c in 0..5 {
        builder.when_transition().assert_zero(sel.clone() * (a[c].clone() - b[c].clone()));
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn eval_ood_and_p38<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    local: &[AB::Var],
    next: &[AB::Var],
    pv: &[E<AB>],
    network: LedgerNetwork,
) {
    let v = |col: usize| -> E<AB> { local[col].dup().into() };
    let per = |col: usize| -> E<AB> { pv[col].clone() };
    let zero_ef: [E<AB>; 5] = core::array::from_fn(|_| E::<AB>::ZERO);
    let one_ef: [E<AB>; 5] = [E::<AB>::ONE, E::<AB>::ZERO, E::<AB>::ZERO, E::<AB>::ZERO, E::<AB>::ZERO];

    let ph0 = per(PP_PH);
    let ph1 = per(PP_PH + 1);
    let ph2 = per(PP_PH + 2);
    let ph3 = per(PP_PH + 3);
    let ph4 = per(PP_PH + 4);
    let cur_ef = ef_slice::<AB>(local, C_OOD_CUR_EF);
    let ef_part = ef_slice::<AB>(local, C_OOD_EF_PART);

    // 1. Initialize OOD accumulators on R_OOD.
    let init = per(PP_OOD_INIT_ALL);
    assert_ef_eq(builder, init.clone(), &ef_part, &zero_ef);
    assert_ef_eq(builder, init.clone(), &ef_slice::<AB>(local, C_OOD_Q_ZETA), &zero_ef);
    assert_ef_eq(builder, init.clone(), &ef_slice::<AB>(local, C_OOD_CONST_C), &zero_ef);
    for k in 0..3 {
        assert_ef_eq(builder, init.clone(), &ef_slice::<AB>(local, C_OOD_EV_ACC + k * 5), &zero_ef);
        assert_ef_eq(builder, init.clone(), &ef_slice::<AB>(local, C_OOD_EV_ACC2 + k * 5), &zero_ef);
    }
    for b in 0..20 {
        assert_ef_eq(builder, init.clone(), &ef_slice::<AB>(local, C_OOD_COEFF_STASH + b * 5), &zero_ef);
    }

    // 2. Exact degree-1 EF5 stream reconstruction from C_RATE[0..16].
    let ef_row = per(PP_OOD_EF_ROW);
    let s13 = per(PP_OOD_S13_INIT);
    let rvs: [E<AB>; 4] = core::array::from_fn(|sl| {
        ph0.clone() * v(C_RATE + sl)
            + ph1.clone() * v(C_RATE + 4 + sl)
            + ph2.clone() * v(C_RATE + 8 + sl)
            + ph3.clone() * v(C_RATE + 12 + sl)
    });
    // Weight of slot `sl` into `cur_ef` / `next_ef_part`: linear in `rvs`!
    let mut b_ef: [[E<AB>; 5]; 4] = core::array::from_fn(|_| zero_ef.clone());
    for sl in 0..4usize {
        for b0 in 0..5usize {
            let sel = per(PP_OOD_B0 + b0);
            let shifted = ext5_mul_x_pow(&[rvs[sl].clone(), E::<AB>::ZERO, E::<AB>::ZERO, E::<AB>::ZERO, E::<AB>::ZERO], (b0 + sl) % 5);
            for c in 0..5 { b_ef[sl][c] = b_ef[sl][c].clone() + sel.clone() * shifted[c].clone(); }
        }
        if sl == 3 {
            for c in 0..5 {
                let add = if c == 0 { s13.clone() * rvs[3].clone() } else { E::<AB>::ZERO };
                b_ef[3][c] = b_ef[3][c].clone() + add;
            }
        }
    }
    let no_comp = per(PP_OOD_NO_COMP);
    let mut all_sum = ef_part.clone();
    for sl in 0..4 {
        all_sum = ext5_add(&all_sum, &b_ef[sl]);
    }
    assert_ef_eq_trans(builder, no_comp, &ef_slice::<AB>(next, C_OOD_EF_PART), &all_sum);
    for split in 0..4usize {
        let sel = per(PP_OOD_SPLIT + split);
        let mut comp_s = ef_part.clone();
        let mut tail_s = zero_ef.clone();
        for sl in 0..4 {
            if sl <= split {
                comp_s = ext5_add(&comp_s, &b_ef[sl]);
            } else {
                tail_s = ext5_add(&tail_s, &b_ef[sl]);
            }
        }
        assert_ef_eq(builder, sel.clone(), &cur_ef, &comp_s);
        assert_ef_eq_trans(builder, sel, &ef_slice::<AB>(next, C_OOD_EF_PART), &tail_s);
    }
    // Hold `ef_part` on `ph4` (when `ef_row == 0`).
    assert_ef_eq_trans(builder, ph4.clone() * per(PP_OOD_HOLD_STREAM), &ef_slice::<AB>(next, C_OOD_EF_PART), &ef_part);

    // 3. Load `C_ST[0..24]` + Horner `range_bool` & `range_sum`.
    let load_st = per(PP_OOD_LOAD_ST);
    for j in 0..23 {
        assert_ef_eq_trans(builder, load_st.clone(), &ef_slice::<AB>(next, C_OOD_A + j * 5), &ef_slice::<AB>(local, C_OOD_A + (j + 1) * 5));
        assert_ef_eq_trans(builder, load_st.clone(), &ef_slice::<AB>(next, C_OOD_B + j * 5), &ef_slice::<AB>(local, C_OOD_B + (j + 1) * 5));
    }
    assert_ef_eq_trans(builder, load_st.clone(), &ef_slice::<AB>(next, C_OOD_A + 23 * 5), &cur_ef);
    assert_ef_eq_trans(builder, load_st, &ef_slice::<AB>(next, C_OOD_B + 23 * 5), &cur_ef);

    let rng_b = per(PP_OOD_RNG_BIT);
    let t_rb = ef_slice::<AB>(local, C_OOD_TMP);
    let rb_exp = ext5_mul(&cur_ef, &ext5_sub(&one_ef, &cur_ef));
    assert_ef_eq(builder, rng_b.clone(), &t_rb, &rb_exp);
    let rb_acc = ef_slice::<AB>(local, C_OOD_EV_ACC2 + 5);
    let rs_acc = ef_slice::<AB>(local, C_OOD_EV_ACC2 + 10);
    let rb_next = ext5_add(&ext5_mul(&rb_acc, &ef_slice::<AB>(local, C_ALPHA)), &t_rb);
    let rs_next = ext5_add(&rs_acc, &ext5_scale_base(&cur_ef, &per(PP_OOD_RNG_W)));
    assert_ef_eq_trans(builder, rng_b.clone(), &ef_slice::<AB>(next, C_OOD_EV_ACC2 + 5), &rb_next);
    assert_ef_eq_trans(builder, rng_b, &ef_slice::<AB>(next, C_OOD_EV_ACC2 + 10), &rs_next);

    // 4. Full Round A/B + Partial Rounds + Full/Partial Transitions.
    let ph_z = [
        ef_slice::<AB>(local, C_OOD_PH),
        ef_slice::<AB>(local, C_OOD_PH + 5),
        ef_slice::<AB>(local, C_OOD_PH + 10),
        ef_slice::<AB>(local, C_OOD_PH + 15),
        ef_slice::<AB>(local, C_OOD_PH + 20),
    ];
    let rc_expr = |r0: &E<AB>, r1: &E<AB>, r2: &E<AB>, r3: &E<AB>| -> [E<AB>; 5] {
        core::array::from_fn(|c| {
            ph_z[0][c].clone() * r0.clone()
                + ph_z[1][c].clone() * r1.clone()
                + ph_z[3][c].clone() * r2.clone()
                + ph_z[4][c].clone() * r3.clone()
        })
    };
    let a_inv = ef_slice::<AB>(local, C_OOD_ALPHA_INV);
    let a_inv2 = ef_slice::<AB>(local, C_OOD_A_INV2);
    let a_pow = ef_slice::<AB>(local, C_OOD_ALPHA_POW);
    let a_pow_p = ef_slice::<AB>(local, C_OOD_ALPHA_P_AUX);
    let ap_n = ef_slice::<AB>(local, C_OOD_APOW_N);

    // FA_X3 (m=3+2j, a_pow starts at alpha^444).
    let fa_x3 = per(PP_OOD_FA_X3);
    assert_ef_eq(builder, per(PP_P38_APOW_START), &a_pow, &ef_slice::<AB>(local, C_OOD_ALPHA_444));
    assert_ef_eq(builder, per(PP_P38_APOW_START + 1), &a_pow, &ef_slice::<AB>(local, C_OOD_ALPHA_443));
    assert_ef_eq(builder, per(PP_P38_APOW_START + 2), &a_pow, &ef_slice::<AB>(local, C_OOD_ALPHA_396));
    assert_ef_eq(builder, per(PP_P38_APOW_START + 3), &a_pow, &ef_slice::<AB>(local, C_OOD_ALPHA_395));
    assert_ef_eq(builder, per(PP_P38_APOW_START + 4), &a_pow, &ef_slice::<AB>(local, C_OOD_ALPHA_348));
    assert_ef_eq(builder, per(PP_P38_APOW_START + 4), &a_pow_p, &ef_slice::<AB>(local, C_OOD_ALPHA_282));

    let rc_ab = rc_expr(&per(PP_OOD_RC), &per(PP_OOD_RC + 1), &per(PP_OOD_RC + 2), &per(PP_OOD_RC + 3));
    let x_fa = ef_slice::<AB>(local, C_OOD_TMP);
    let x2_fa = ef_slice::<AB>(local, C_OOD_TMP + 5);
    let c_fa = ef_slice::<AB>(local, C_OOD_TMP + 10);
    let e_sq = ef_slice::<AB>(local, C_OOD_TMP2);
    let push_fa = ef_slice::<AB>(local, C_OOD_TMP2 + 5);
    assert_ef_eq(builder, fa_x3.clone(), &x_fa, &ext5_add(&ef_slice::<AB>(local, C_OOD_A), &rc_ab));
    assert_ef_eq(builder, fa_x3.clone(), &x2_fa, &ext5_mul(&x_fa, &x_fa));
    assert_ef_eq(builder, fa_x3.clone(), &c_fa, &ext5_sub(&cur_ef, &ext5_mul(&x2_fa, &x_fa)));
    assert_ef_eq(builder, fa_x3.clone(), &e_sq, &ext5_mul(&cur_ef, &cur_ef));
    assert_ef_eq(builder, fa_x3.clone(), &push_fa, &ext5_mul(&e_sq, &x_fa));
    assert_ef_eq_trans(builder, fa_x3.clone(), &ef_slice::<AB>(next, C_OOD_EV_ACC), &ext5_add(&ef_slice::<AB>(local, C_OOD_EV_ACC), &ext5_mul(&a_pow, &c_fa)));
    assert_ef_eq_trans(builder, fa_x3.clone(), &ef_slice::<AB>(next, C_OOD_ALPHA_POW), &ext5_mul(&a_pow, &a_inv2));
    for j in 0..23 {
        assert_ef_eq_trans(builder, fa_x3.clone(), &ef_slice::<AB>(next, C_OOD_A + j * 5), &ef_slice::<AB>(local, C_OOD_A + (j + 1) * 5));
    }
    assert_ef_eq_trans(builder, fa_x3, &ef_slice::<AB>(next, C_OOD_A + 23 * 5), &push_fa);

    // FA_AP (m=4+2j, e=81 applies ext_lin(&mut shifted_OOD_A)!).
    let fa_ap = per(PP_OOD_FA_AP);
    let c_ap = ef_slice::<AB>(local, C_OOD_TMP);
    let ext_a_sel = per(PP_OOD_EXT_A);
    let fa_ap_no_ext = fa_ap.clone() * (E::<AB>::ONE - ext_a_sel.clone());
    assert_ef_eq(builder, fa_ap.clone(), &c_ap, &ext5_sub(&cur_ef, &ef_slice::<AB>(local, C_OOD_A)));
    assert_ef_eq_trans(builder, fa_ap.clone(), &ef_slice::<AB>(next, C_OOD_EV_ACC), &ext5_add(&ef_slice::<AB>(local, C_OOD_EV_ACC), &ext5_mul(&a_pow, &c_ap)));
    assert_ef_eq_trans(builder, fa_ap_no_ext.clone(), &ef_slice::<AB>(next, C_OOD_ALPHA_POW), &ext5_mul(&a_pow, &a_inv2));
    for j in 0..23 {
        assert_ef_eq_trans(builder, fa_ap_no_ext.clone(), &ef_slice::<AB>(next, C_OOD_A + j * 5), &ef_slice::<AB>(local, C_OOD_A + (j + 1) * 5));
    }
    assert_ef_eq_trans(builder, fa_ap_no_ext, &ef_slice::<AB>(next, C_OOD_A + 23 * 5), &cur_ef);
    let mut shifted_ap: [[E<AB>; 5]; W] = core::array::from_fn(|j| if j < 23 { ef_slice::<AB>(local, C_OOD_A + (j + 1) * 5) } else { cur_ef.clone() });
    ext_lin_ef24(&mut shifted_ap);
    for j in 0..24 {
        assert_ef_eq_trans(builder, fa_ap.clone() * ext_a_sel.clone(), &ef_slice::<AB>(next, C_OOD_A + j * 5), &shifted_ap[j]);
    }

    // Partial rounds (overlapping e=34..76 using disjoint C_OOD_P_X3, C_OOD_TMP2, C_OOD_ALPHA_P_AUX).
    let p_x3_sel = per(PP_OOD_P_X3);
    assert_ef_eq(builder, p_x3_sel.clone(), &ef_slice::<AB>(local, C_OOD_P_X3), &cur_ef);
    assert_ef_eq_trans(builder, per(PP_OOD_P_X3_HOLD), &ef_slice::<AB>(next, C_OOD_P_X3), &ef_slice::<AB>(local, C_OOD_P_X3));
    let p_post_sel = per(PP_OOD_P_POST);
    let p_x3_val = ef_slice::<AB>(local, C_OOD_P_X3);
    let inp_p = ext5_add(&ef_slice::<AB>(local, C_OOD_B), &[per(PP_OOD_PRC), E::<AB>::ZERO, E::<AB>::ZERO, E::<AB>::ZERO, E::<AB>::ZERO]);
    // Use `C_OOD_TMP`? NO — FA_X3/FA_AP uses `C_OOD_TMP`! Stage `inp2, px3_sq` in `C_OOD_TMP2` (`p_post` overlaps `FA_X3/FA_AP`, so use `C_OOD_EXT[0..25]` — 100% free until R_OOD+505!).
    let pi_st = ef_slice::<AB>(local, C_OOD_EXT);
    let pi_sq = ef_slice::<AB>(local, C_OOD_EXT + 5);
    let px3_sq = ef_slice::<AB>(local, C_OOD_EXT + 10);
    let pc1 = ef_slice::<AB>(local, C_OOD_EXT + 15);
    let pc2 = ef_slice::<AB>(local, C_OOD_EXT + 20);
    assert_ef_eq(builder, p_post_sel.clone(), &pi_st, &inp_p);
    assert_ef_eq(builder, p_post_sel.clone(), &pi_sq, &ext5_mul(&pi_st, &pi_st));
    assert_ef_eq(builder, p_post_sel.clone(), &px3_sq, &ext5_mul(&p_x3_val, &p_x3_val));
    assert_ef_eq(builder, p_post_sel.clone(), &pc1, &ext5_sub(&p_x3_val, &ext5_mul(&pi_sq, &pi_st)));
    assert_ef_eq(builder, p_post_sel.clone(), &pc2, &ext5_sub(&cur_ef, &ext5_mul(&px3_sq, &pi_st)));
    let p_ap_n = ef_slice::<AB>(local, C_OOD_EXT + 25);
    assert_ef_eq(builder, p_post_sel.clone(), &p_ap_n, &ext5_mul(&a_pow_p, &a_inv));
    let p_add = ext5_add(&ext5_mul(&a_pow_p, &pc1), &ext5_mul(&p_ap_n, &pc2));
    assert_ef_eq_trans(builder, p_post_sel.clone(), &ef_slice::<AB>(next, C_OOD_EV_ACC + 10), &ext5_add(&ef_slice::<AB>(local, C_OOD_EV_ACC + 10), &p_add));
    assert_ef_eq_trans(builder, p_post_sel.clone(), &ef_slice::<AB>(next, C_OOD_ALPHA_P_AUX), &ext5_mul(&a_pow_p, &a_inv2));
    let mut b_rot: [[E<AB>; 5]; W] = core::array::from_fn(|j| if j == 0 { cur_ef.clone() } else { ef_slice::<AB>(local, C_OOD_B + j * 5) });
    int_lin_ef24(&mut b_rot);
    for j in 0..24 {
        assert_ef_eq_trans(builder, p_post_sel.clone(), &ef_slice::<AB>(next, C_OOD_B + j * 5), &b_rot[j]);
    }
    let _ = ef_row;

    // FB_Y3 (e=82..106).
    let fb_y3 = per(PP_OOD_FB_Y3);
    assert_ef_eq(builder, fb_y3.clone(), &x_fa, &ext5_add(&ef_slice::<AB>(local, C_OOD_A), &rc_ab));
    assert_ef_eq(builder, fb_y3.clone(), &x2_fa, &ext5_mul(&x_fa, &x_fa));
    assert_ef_eq(builder, fb_y3.clone(), &c_fa, &ext5_sub(&cur_ef, &ext5_mul(&x2_fa, &x_fa)));
    assert_ef_eq_trans(builder, fb_y3.clone(), &ef_slice::<AB>(next, C_OOD_EV_ACC), &ext5_add(&ef_slice::<AB>(local, C_OOD_EV_ACC), &ext5_mul(&a_pow, &c_fa)));
    assert_ef_eq_trans(builder, fb_y3.clone(), &ef_slice::<AB>(next, C_OOD_ALPHA_POW), &ext5_mul(&a_pow, &a_inv2));
    for j in 0..23 {
        assert_ef_eq_trans(builder, fb_y3.clone(), &ef_slice::<AB>(next, C_OOD_A + j * 5), &ef_slice::<AB>(local, C_OOD_A + (j + 1) * 5));
        assert_ef_eq_trans(builder, fb_y3.clone(), &ef_slice::<AB>(next, C_OOD_SIDE + j * 5), &ef_slice::<AB>(local, C_OOD_SIDE + (j + 1) * 5));
    }
    assert_ef_eq_trans(builder, fb_y3.clone(), &ef_slice::<AB>(next, C_OOD_A + 23 * 5), &x_fa);
    assert_ef_eq_trans(builder, fb_y3, &ef_slice::<AB>(next, C_OOD_SIDE + 23 * 5), &cur_ef);

    // FB_Y6 (e=106..130, e=129 applies ext_lin(&mut shifted_OOD_A)!).
    let fb_y6 = per(PP_OOD_FB_Y6);
    let y3_s = ef_slice::<AB>(local, C_OOD_SIDE);
    assert_ef_eq(builder, fb_y6.clone(), &x2_fa, &ext5_mul(&y3_s, &y3_s));
    assert_ef_eq(builder, fb_y6.clone(), &c_fa, &ext5_sub(&cur_ef, &x2_fa));
    assert_ef_eq(builder, fb_y6.clone(), &push_fa, &ext5_mul(&cur_ef, &ef_slice::<AB>(local, C_OOD_A)));
    assert_ef_eq_trans(builder, fb_y6.clone(), &ef_slice::<AB>(next, C_OOD_EV_ACC), &ext5_add(&ef_slice::<AB>(local, C_OOD_EV_ACC), &ext5_mul(&a_pow, &c_fa)));
    let fb_y6_no_ext = fb_y6.clone() * (E::<AB>::ONE - ext_a_sel.clone());
    assert_ef_eq_trans(builder, fb_y6_no_ext.clone(), &ef_slice::<AB>(next, C_OOD_ALPHA_POW), &ext5_mul(&a_pow, &a_inv2));
    for j in 0..23 {
        assert_ef_eq_trans(builder, fb_y6.clone(), &ef_slice::<AB>(next, C_OOD_SIDE + j * 5), &ef_slice::<AB>(local, C_OOD_SIDE + (j + 1) * 5));
    }
    for j in 0..23 {
        assert_ef_eq_trans(builder, fb_y6_no_ext.clone(), &ef_slice::<AB>(next, C_OOD_A + j * 5), &ef_slice::<AB>(local, C_OOD_A + (j + 1) * 5));
    }
    assert_ef_eq_trans(builder, fb_y6_no_ext, &ef_slice::<AB>(next, C_OOD_A + 23 * 5), &push_fa);
    let mut shifted_fo: [[E<AB>; 5]; W] = core::array::from_fn(|j| if j < 23 { ef_slice::<AB>(local, C_OOD_A + (j + 1) * 5) } else { push_fa.clone() });
    ext_lin_ef24(&mut shifted_fo);
    for j in 0..24 {
        assert_ef_eq_trans(builder, fb_y6.clone() * ext_a_sel.clone(), &ef_slice::<AB>(next, C_OOD_A + j * 5), &shifted_fo[j]);
    }

    // Load local side (26 elems), trans_st (24 elems), next side head (16), next side tail (6).
    let lside = per(PP_OOD_LOAD_SIDE);
    for j in 0..25 {
        assert_ef_eq_trans(builder, lside.clone(), &ef_slice::<AB>(next, C_OOD_SIDE + j * 5), &ef_slice::<AB>(local, C_OOD_SIDE + (j + 1) * 5));
    }
    assert_ef_eq_trans(builder, lside, &ef_slice::<AB>(next, C_OOD_SIDE + 25 * 5), &cur_ef);

    let tr = per(PP_OOD_TRANS_ST);
    let diff_ft = ext5_sub(&cur_ef, &ef_slice::<AB>(local, C_OOD_A));
    let diff_pt = ext5_sub(&cur_ef, &ef_slice::<AB>(local, C_OOD_B));
    assert_ef_eq_trans(builder, tr.clone(), &ef_slice::<AB>(next, C_OOD_EV_ACC + 5), &ext5_add(&ef_slice::<AB>(local, C_OOD_EV_ACC + 5), &ext5_mul(&a_pow, &diff_ft)));
    assert_ef_eq_trans(builder, tr.clone(), &ef_slice::<AB>(next, C_OOD_EV_ACC2), &ext5_add(&ef_slice::<AB>(local, C_OOD_EV_ACC2), &ext5_mul(&a_pow_p, &diff_pt)));
    assert_ef_eq_trans(builder, tr.clone(), &ef_slice::<AB>(next, C_OOD_ALPHA_POW), &ext5_mul(&a_pow, &a_inv));
    assert_ef_eq_trans(builder, tr.clone(), &ef_slice::<AB>(next, C_OOD_ALPHA_P_AUX), &ext5_mul(&a_pow_p, &a_inv));
    for j in 0..23 {
        assert_ef_eq_trans(builder, tr.clone(), &ef_slice::<AB>(next, C_OOD_A + j * 5), &ef_slice::<AB>(local, C_OOD_A + (j + 1) * 5));
        assert_ef_eq_trans(builder, tr.clone(), &ef_slice::<AB>(next, C_OOD_B + j * 5), &ef_slice::<AB>(local, C_OOD_B + (j + 1) * 5));
    }
    assert_ef_eq_trans(builder, tr.clone(), &ef_slice::<AB>(next, C_OOD_A + 23 * 5), &ef_slice::<AB>(local, C_OOD_A));
    assert_ef_eq_trans(builder, tr, &ef_slice::<AB>(next, C_OOD_B + 23 * 5), &cur_ef);

    let lnh = per(PP_OOD_LOAD_NS_H);
    for j in 0..15 {
        assert_ef_eq_trans(builder, lnh.clone(), &ef_slice::<AB>(next, C_OOD_NS_HEAD + j * 5), &ef_slice::<AB>(local, C_OOD_NS_HEAD + (j + 1) * 5));
    }
    assert_ef_eq_trans(builder, lnh, &ef_slice::<AB>(next, C_OOD_NS_HEAD + 15 * 5), &cur_ef);
    let lnt = per(PP_OOD_LOAD_NS_T);
    for j in 0..5 {
        assert_ef_eq_trans(builder, lnt.clone(), &ef_slice::<AB>(next, C_OOD_NS_TAIL + j * 5), &ef_slice::<AB>(local, C_OOD_NS_TAIL + (j + 1) * 5));
    }
    assert_ef_eq_trans(builder, lnt, &ef_slice::<AB>(next, C_OOD_NS_TAIL + 5 * 5), &cur_ef);

    // 5. Quotient chunk recomposition `Q(zeta) = sum zps[i] * sum ch[i][b] * X^b`.
    let q_cur = ef_slice::<AB>(local, C_OOD_Q_CUR);
    let q_zeta = ef_slice::<AB>(local, C_OOD_Q_ZETA);
    assert_ef_eq_trans(builder, per(PP_OOD_Q_B), &ef_slice::<AB>(next, C_OOD_Q_CUR), &cur_ef);
    for b in 1..4usize {
        let term = ext5_mul_x_pow(&cur_ef, b);
        assert_ef_eq_trans(builder, per(PP_OOD_Q_B + b), &ef_slice::<AB>(next, C_OOD_Q_CUR), &ext5_add(&q_cur, &term));
    }
    let q_fin = ext5_add(&q_cur, &ext5_mul_x_pow(&cur_ef, 4));
    for ci in 0..8usize {
        let sel_c = per(PP_OOD_Q_ZPS + ci);
        let prod = ext5_mul(&ef_slice::<AB>(local, C_OOD_ZPS + ci * 5), &q_fin);
        assert_ef_eq_trans(builder, sel_c, &ef_slice::<AB>(next, C_OOD_Q_ZETA), &ext5_add(&q_zeta, &prod));
    }

    // Holds across idle rows.
    let ha = per(PP_OOD_HOLD_A);
    let ha_all = per(PP_OOD_A_HOLD_ALL);
    for j in 0..24 { assert_ef_eq_trans(builder, ha.clone(), &ef_slice::<AB>(next, C_OOD_A + j * 5), &ef_slice::<AB>(local, C_OOD_A + j * 5)); }
    for j in 0..8 { assert_ef_eq_trans(builder, ha_all.clone(), &ef_slice::<AB>(next, C_OOD_A + j * 5), &ef_slice::<AB>(local, C_OOD_A + j * 5)); }
    let hb = per(PP_OOD_HOLD_B);
    for j in 0..24 { assert_ef_eq_trans(builder, hb.clone(), &ef_slice::<AB>(next, C_OOD_B + j * 5), &ef_slice::<AB>(local, C_OOD_B + j * 5)); }
    let hs = per(PP_OOD_HOLD_SIDE);
    for j in 0..26 { assert_ef_eq_trans(builder, hs.clone(), &ef_slice::<AB>(next, C_OOD_SIDE + j * 5), &ef_slice::<AB>(local, C_OOD_SIDE + j * 5)); }
    let hnh = per(PP_OOD_HOLD_NS_H);
    for j in 0..16 { assert_ef_eq_trans(builder, hnh.clone(), &ef_slice::<AB>(next, C_OOD_NS_HEAD + j * 5), &ef_slice::<AB>(local, C_OOD_NS_HEAD + j * 5)); }
    let hnt = per(PP_OOD_HOLD_NS_T);
    for j in 0..6 { assert_ef_eq_trans(builder, hnt.clone(), &ef_slice::<AB>(next, C_OOD_NS_TAIL + j * 5), &ef_slice::<AB>(local, C_OOD_NS_TAIL + j * 5)); }
    let hq = per(PP_OOD_HOLD_Q);
    assert_ef_eq_trans(builder, hq.clone(), &ef_slice::<AB>(next, C_OOD_Q_CUR), &q_cur);
    assert_ef_eq_trans(builder, hq, &ef_slice::<AB>(next, C_OOD_Q_ZETA), &q_zeta);
    let hev = per(PP_OOD_HOLD_EV);
    for k in 0..3 {
        assert_ef_eq_trans(builder, hev.clone(), &ef_slice::<AB>(next, C_OOD_EV_ACC + k * 5), &ef_slice::<AB>(local, C_OOD_EV_ACC + k * 5));
    }
    assert_ef_eq_trans(builder, hev, &ef_slice::<AB>(next, C_OOD_EV_ACC2), &ef_slice::<AB>(local, C_OOD_EV_ACC2));
    let hrb = per(PP_OOD_HOLD_RB);
    assert_ef_eq_trans(builder, hrb.clone(), &ef_slice::<AB>(next, C_OOD_EV_ACC2 + 5), &ef_slice::<AB>(local, C_OOD_EV_ACC2 + 5));
    assert_ef_eq_trans(builder, hrb, &ef_slice::<AB>(next, C_OOD_EV_ACC2 + 10), &ef_slice::<AB>(local, C_OOD_EV_ACC2 + 10));
    assert_ef_eq_trans(builder, per(PP_OOD_HOLD_APOW), &ef_slice::<AB>(next, C_OOD_ALPHA_POW), &a_pow);
    assert_ef_eq_trans(builder, per(PP_OOD_HOLD_APOW_P), &ef_slice::<AB>(next, C_OOD_ALPHA_P_AUX), &a_pow_p);
    // Also seed partial-round `a_pow_p = alpha_324` at start of `e=34` (`PP_P38_APOW_START`)!
    assert_ef_eq(builder, per(PP_P38_APOW_START), &a_pow_p, &ef_slice::<AB>(local, C_OOD_ALPHA_324));

    // 6. Parts 3..8 (rows R_OOD+490..+615): exact constraint indices m=189..448!
    let dummy = ef_slice::<AB>(local, C_OOD_SIDE + 16 * 5);
    let pb = ef_slice::<AB>(local, C_OOD_SIDE + 17 * 5);
    let loc_a = |j: usize| ef_slice::<AB>(local, C_OOD_SIDE + j * 5);
    let loc_b = |j: usize| ef_slice::<AB>(local, C_OOD_SIDE + (8 + j) * 5);
    let loc_acc = |l: usize| ef_slice::<AB>(local, C_OOD_SIDE + (22 + l) * 5);
    let nxt_a = |j: usize| ef_slice::<AB>(local, C_OOD_NS_HEAD + j * 5);
    let nxt_b = |j: usize| ef_slice::<AB>(local, C_OOD_NS_HEAD + (8 + j) * 5);
    let nxt_pb = ef_slice::<AB>(local, C_OOD_NS_TAIL + 5);
    let nxt_acc = |l: usize| ef_slice::<AB>(local, C_OOD_NS_TAIL + (2 + l) * 5);
    let full_out = |j: usize| ef_slice::<AB>(local, C_OOD_A + j * 5);
    let is_trans = ef_slice::<AB>(local, C_OOD_CLAIMS + 40);
    let w_active = ef_slice::<AB>(local, C_OOD_CLAIMS + 5);
    let merk_lvl = ef_slice::<AB>(local, C_OOD_CLAIMS);
    let const_c = ef_slice::<AB>(local, C_OOD_CONST_C);
    let stash = |b: usize| ef_slice::<AB>(local, C_OOD_COEFF_STASH + b * 5);
    let stash_n = |b: usize| ef_slice::<AB>(next, C_OOD_COEFF_STASH + b * 5);

    // Helper: pair of constraints (c0, c1) added to buckets (b0, b1) scaled by is_trans?
    let step2 = |builder: &mut AB, sel: E<AB>, c0: [E<AB>; 5], c1: [E<AB>; 5], b0: usize, b1: usize, mul_t: bool| {
        assert_ef_eq(builder, sel.clone(), &ap_n, &ext5_mul(&a_pow, &a_inv));
        let w0_s = ef_slice::<AB>(local, C_OOD_TMP2);
        let w1_s = ef_slice::<AB>(local, C_OOD_TMP2 + 5);
        let w0 = if mul_t { ext5_mul(&is_trans, &a_pow) } else { a_pow.clone() };
        let w1 = if mul_t { ext5_mul(&is_trans, &ap_n) } else { ap_n.clone() };
        assert_ef_eq(builder, sel.clone(), &w0_s, &w0);
        assert_ef_eq(builder, sel.clone(), &w1_s, &w1);
        let t0 = ef_slice::<AB>(local, C_OOD_TMP);
        let t1 = ef_slice::<AB>(local, C_OOD_TMP + 5);
        assert_ef_eq(builder, sel.clone(), &t0, &ext5_mul(&w0_s, &c0));
        assert_ef_eq(builder, sel.clone(), &t1, &ext5_mul(&w1_s, &c1));
        if b0 == b1 {
            assert_ef_eq_trans(builder, sel.clone(), &stash_n(b0), &ext5_add(&stash(b0), &ext5_add(&t0, &t1)));
        } else {
            assert_ef_eq_trans(builder, sel.clone(), &stash_n(b0), &ext5_add(&stash(b0), &t0));
            assert_ef_eq_trans(builder, sel.clone(), &stash_n(b1), &ext5_add(&stash(b1), &t1));
        }
        assert_ef_eq_trans(builder, sel, &ef_slice::<AB>(next, C_OOD_ALPHA_POW), &ext5_mul(&a_pow, &a_inv2));
    };

    // m=189,190: dummy*(1-dummy), pb*(1-pb) -> CONST_C
    let bsel = per(PP_P38_BOOLEANS);
    assert_ef_eq(builder, bsel.clone(), &a_pow, &ef_slice::<AB>(local, C_OOD_ALPHA_258));
    assert_ef_eq(builder, bsel.clone(), &ap_n, &ext5_mul(&a_pow, &a_inv));
    let bd = ext5_mul(&dummy, &ext5_sub(&one_ef, &dummy));
    let bp = ext5_mul(&pb, &ext5_sub(&one_ef, &pb));
    let bt0 = ef_slice::<AB>(local, C_OOD_TMP);
    let bt1 = ef_slice::<AB>(local, C_OOD_TMP + 5);
    assert_ef_eq(builder, bsel.clone(), &bt0, &ext5_mul(&a_pow, &bd));
    assert_ef_eq(builder, bsel.clone(), &bt1, &ext5_mul(&ap_n, &bp));
    assert_ef_eq_trans(builder, bsel.clone(), &ef_slice::<AB>(next, C_OOD_CONST_C), &ext5_add(&const_c, &ext5_add(&bt0, &bt1)));
    assert_ef_eq_trans(builder, bsel, &ef_slice::<AB>(next, C_OOD_ALPHA_POW), &ext5_mul(&a_pow, &a_inv2));

    // m=191..207: keep_a, keep_b
    let kab = per(PP_P38_KEEP_AB);
    let mut c_ka = zero_ef.clone();
    let mut c_kb = zero_ef.clone();
    for j in 0..8 {
        let pj = per(PP_P38_PAIR_IDX + j);
        let da = ext5_sub(&nxt_a(j), &loc_a(j));
        let db = ext5_sub(&nxt_b(j), &loc_b(j));
        for c in 0..5 {
            c_ka[c] = c_ka[c].clone() + pj.clone() * da[c].clone();
            c_kb[c] = c_kb[c].clone() + pj.clone() * db[c].clone();
        }
    }
    step2(builder, kab, c_ka, c_kb, B_KEEP_A, B_KEEP_B, true);

    // m=207..212: keep_dummy, keep_acc[0..4]
    let kda = per(PP_P38_KEEP_DA);
    step2(builder, kda, ext5_sub(&ef_slice::<AB>(local, C_OOD_NS_TAIL), &dummy), ext5_sub(&nxt_acc(0), &loc_acc(0)), B_KEEP_DUMMY, B_KEEP_ACC, true);
    let ka12 = per(PP_P38_KEEP_A12);
    step2(builder, ka12, ext5_sub(&nxt_acc(1), &loc_acc(1)), ext5_sub(&nxt_acc(2), &loc_acc(2)), B_KEEP_ACC, B_KEEP_ACC, true);
    let ka3 = per(PP_P38_KEEP_A3);
    assert_ef_eq(builder, ka3.clone(), &ef_slice::<AB>(local, C_OOD_TMP), &ext5_mul(&is_trans, &a_pow));
    assert_ef_eq_trans(builder, ka3.clone(), &stash_n(B_KEEP_ACC), &ext5_add(&stash(B_KEEP_ACC), &ext5_mul(&ef_slice::<AB>(local, C_OOD_TMP), &ext5_sub(&nxt_acc(3), &loc_acc(3)))));
    assert_ef_eq_trans(builder, ka3, &ef_slice::<AB>(next, C_OOD_ALPHA_POW), &ext5_mul(&a_pow, &a_inv));

    // m=212..228: range_bool * alpha^{220} added to RG0..RG3! Advance alpha_pow by alpha_inv^16!
    let rb_sel = per(PP_P38_RNG_BOOL);
    let a220 = ef_slice::<AB>(local, C_OOD_TMP);
    assert_ef_eq(builder, rb_sel.clone(), &a220, &ext5_mul(&a_pow, &ef_slice::<AB>(local, C_OOD_A_INV15)));
    let rb_term = ef_slice::<AB>(local, C_OOD_TMP + 5);
    assert_ef_eq(builder, rb_sel.clone(), &rb_term, &ext5_mul(&a220, &rb_acc));
    for b in B_RG0..=B_RG3 {
        assert_ef_eq_trans(builder, rb_sel.clone(), &stash_n(b), &ext5_add(&stash(b), &rb_term));
    }
    assert_ef_eq_trans(builder, rb_sel, &ef_slice::<AB>(next, C_OOD_ALPHA_POW), &ext5_mul(&a220, &a_inv));

    // m=228..232: rg0..rg3
    step2(builder, per(PP_P38_RG01), ext5_sub(&loc_b(0), &rs_acc), ext5_sub(&loc_b(1), &rs_acc), B_RG0, B_RG1, false);
    step2(builder, per(PP_P38_RG23), ext5_sub(&loc_b(2), &rs_acc), ext5_sub(&loc_b(3), &rs_acc), B_RG2, B_RG3, false);

    // Header helper (`make_header`): net/chain constant, asset/dcontrib scaled by `w_active`!
    let chain = network.chain_id();
    let net = Val::new(u32::from(network.tag_byte()));
    let chi = Val::new((chain >> 16) & 0xFFFF);
    let clo = Val::new(chain & 0xFFFF);
    let ahi = ext5_scale_base(&w_active, &per(PP_PIN_VAL));
    let alo = ext5_scale_base(&w_active, &per(PP_PIN_VAL + 1));
    let make_hdr = |op_tag: u32, meta: [E<AB>; 5]| -> [[E<AB>; 5]; 8] {
        [
            ef_const::<AB>(Val::new(PROTO_0)),
            ef_const::<AB>(Val::new(PROTO_1)),
            ef_const::<AB>(Val::new(op_tag)),
            ef_const::<AB>(net),
            ef_const::<AB>(chi),
            ef_const::<AB>(clo),
            meta,
            one_ef.clone(),
        ]
    };

    // 6 next-op setups + rotate-by-2 checks:
    let st_pk = {
        let hdr = make_hdr(OP_TAG_PK, ef_const::<AB>(Val::new(8)));
        let mut st: [[E<AB>; 5]; W] = core::array::from_fn(|j| if j < 8 { nxt_a(j) } else if j < 16 { zero_ef.clone() } else { hdr[j - 16].clone() });
        ext_lin_ef24(&mut st);
        st
    };
    let st_n1i = {
        let hdr = make_hdr(OP_TAG_NOTE, ef_const::<AB>(Val::new(22)));
        let mut st: [[E<AB>; 5]; W] = core::array::from_fn(|j| match j {
            0 => ahi.clone(), 1 => alo.clone(), 2..=5 => loc_b(5 - j),
            6..=13 => full_out(j - 6), 14..=15 => nxt_b(j - 14), _ => hdr[j - 16].clone(),
        });
        ext_lin_ef24(&mut st);
        st
    };
    let st_n1o = {
        let hdr = make_hdr(OP_TAG_NOTE, ef_const::<AB>(Val::new(22)));
        let mut st: [[E<AB>; 5]; W] = core::array::from_fn(|j| match j {
            0 => ahi.clone(), 1 => alo.clone(), 2..=5 => loc_b(5 - j),
            6..=13 => loc_a(j - 6), 14..=15 => nxt_b(j - 14), _ => hdr[j - 16].clone(),
        });
        ext_lin_ef24(&mut st);
        st
    };
    let st_n2 = {
        let fo_j = |j: usize| if j < 8 { full_out(j) } else { ef_slice::<AB>(local, C_OOD_FO_TAIL + (j - 8) * 5) };
        let mut st: [[E<AB>; 5]; W] = core::array::from_fn(|j| if j < 6 { ext5_add(&fo_j(j), &loc_b(2 + j)) } else { fo_j(j) });
        ext_lin_ef24(&mut st);
        st
    };
    let fo_save = per(PP_OOD_FO_SAVE);
    let fo_hold = per(PP_OOD_FO_HOLD);
    for j in 0..16 {
        assert_ef_eq(builder, fo_save.clone(), &ef_slice::<AB>(local, C_OOD_FO_TAIL + j * 5), &ef_slice::<AB>(local, C_OOD_A + (8 + j) * 5));
        assert_ef_eq_trans(builder, fo_save.clone(), &ef_slice::<AB>(next, C_OOD_FO_TAIL + j * 5), &ef_slice::<AB>(local, C_OOD_FO_TAIL + j * 5));
        assert_ef_eq_trans(builder, fo_hold.clone(), &ef_slice::<AB>(next, C_OOD_FO_TAIL + j * 5), &ef_slice::<AB>(local, C_OOD_FO_TAIL + j * 5));
    }
    let st_nf = {
        let hdr = make_hdr(OP_TAG_NULLIFIER, ef_const::<AB>(Val::new(16)));
        let mut st: [[E<AB>; 5]; W] = core::array::from_fn(|j| if j < 8 { loc_a(j) } else if j < 16 { nxt_b(j - 8) } else { hdr[j - 16].clone() });
        ext_lin_ef24(&mut st);
        st
    };
    let st_merk = {
        let meta = ext5_add(&ef_const::<AB>(Val::new(16u32 << 8)), &merk_lvl);
        let hdr = make_hdr(OP_TAG_MERKLE_NODE, meta);
        let om_pb = ext5_sub(&one_ef, &nxt_pb);
        let mut st: [[E<AB>; 5]; W] = core::array::from_fn(|j| {
            if j < 8 {
                ext5_add(&ext5_mul(&nxt_pb, &nxt_b(j)), &ext5_mul(&om_pb, &nxt_a(j)))
            } else if j < 16 {
                let jj = j - 8;
                ext5_add(&ext5_mul(&nxt_pb, &nxt_a(jj)), &ext5_mul(&om_pb, &nxt_b(jj)))
            } else {
                hdr[j - 16].clone()
            }
        });
        ext_lin_ef24(&mut st);
        st
    };
    let all_sts = [st_pk, st_n1i, st_n1o, st_n2, st_nf, st_merk];
    let st_buckets = [B_NX_PK, B_NX_N1I, B_NX_N1O, B_NX_N2, B_NX_NF, B_NX_MERK];
    for idx in 0..6 {
        let s_sel = per(PP_P38_SETUP_ST + idx);
        for j in 0..24 {
            assert_ef_eq_trans(builder, s_sel.clone(), &ef_slice::<AB>(next, C_OOD_EXT + j * 5), &all_sts[idx][j]);
        }
        let r_sel = per(PP_P38_ROT2_ST + idx);
        step2(
            builder,
            r_sel.clone(),
            ext5_sub(&ef_slice::<AB>(local, C_OOD_B), &ef_slice::<AB>(local, C_OOD_EXT)),
            ext5_sub(&ef_slice::<AB>(local, C_OOD_B + 5), &ef_slice::<AB>(local, C_OOD_EXT + 5)),
            st_buckets[idx],
            st_buckets[idx],
            true,
        );
        for j in 0..24 {
            let src = (j + 2) % 24;
            assert_ef_eq_trans(builder, r_sel.clone(), &ef_slice::<AB>(next, C_OOD_B + j * 5), &ef_slice::<AB>(local, C_OOD_B + src * 5));
            assert_ef_eq_trans(builder, per(PP_P38_EXT_ROT), &ef_slice::<AB>(next, C_OOD_EXT + j * 5), &ef_slice::<AB>(local, C_OOD_EXT + src * 5));
        }
    }

    // N1I aux (m=280..288: stage b_sel, acc_d1 in C_OOD_EXT to stay strictly degree <= 4!).
    let n1ia = per(PP_P38_N1I_AUX);
    let mut b_sel = zero_ef.clone();
    let mut ca1 = zero_ef.clone();
    for l in 0..4 {
        let pl = per(PP_P38_PAIR_IDX + l);
        let bl = loc_b(l);
        let d1 = ext5_sub(&nxt_acc(l), &ext5_add(&loc_acc(l), &bl));
        for c in 0..5 {
            b_sel[c] = b_sel[c].clone() + pl.clone() * bl[c].clone();
            ca1[c] = ca1[c].clone() + pl.clone() * d1[c].clone();
        }
    }
    let bs_st = ef_slice::<AB>(local, C_OOD_EXT);
    let ca_st = ef_slice::<AB>(local, C_OOD_EXT + 5);
    let ia_st = ef_slice::<AB>(local, C_OOD_EXT + 10);
    assert_ef_eq(builder, n1ia.clone(), &bs_st, &b_sel);
    assert_ef_eq(builder, n1ia.clone(), &ca_st, &ca1);
    assert_ef_eq(builder, n1ia.clone(), &ap_n, &ext5_mul(&a_pow, &a_inv));
    assert_ef_eq(builder, n1ia.clone(), &ia_st, &ext5_mul(&is_trans, &ap_n));
    let nt0 = ef_slice::<AB>(local, C_OOD_TMP);
    let nt1 = ef_slice::<AB>(local, C_OOD_TMP + 5);
    let d0_st = ext5_mul(&dummy, &bs_st);
    assert_ef_eq(builder, n1ia.clone(), &nt0, &ext5_mul(&a_pow, &d0_st));
    assert_ef_eq(builder, n1ia.clone(), &nt1, &ext5_mul(&ia_st, &ca_st));
    assert_ef_eq_trans(builder, n1ia.clone(), &stash_n(B_NX_N1I), &ext5_add(&stash(B_NX_N1I), &ext5_add(&nt0, &nt1)));
    assert_ef_eq_trans(builder, n1ia, &ef_slice::<AB>(next, C_OOD_ALPHA_POW), &ext5_mul(&a_pow, &a_inv2));

    // N1O aux (m=312..316).
    let n1oa = per(PP_P38_N1O_AUX);
    let mut co0 = zero_ef.clone();
    let mut co1 = zero_ef.clone();
    for k in 0..2 {
        let pk = per(PP_P38_PAIR_IDX + k);
        let d0 = ext5_sub(&nxt_acc(2 * k), &ext5_sub(&loc_acc(2 * k), &loc_b(2 * k)));
        let d1 = ext5_sub(&nxt_acc(2 * k + 1), &ext5_sub(&loc_acc(2 * k + 1), &loc_b(2 * k + 1)));
        for c in 0..5 {
            co0[c] = co0[c].clone() + pk.clone() * d0[c].clone();
            co1[c] = co1[c].clone() + pk.clone() * d1[c].clone();
        }
    }
    step2(builder, n1oa, co0, co1, B_NX_N1O, B_NX_N1O, true);

    // NF_B (m=340..348), MERK_F (m=372..380), LOAD_A (m=380..388).
    let pair_ev = |sel: E<AB>, f0: &dyn Fn(usize) -> [E<AB>; 5], bkt: usize, mul_t: bool, builder: &mut AB| {
        let mut s0 = zero_ef.clone();
        let mut s1 = zero_ef.clone();
        for k in 0..4 {
            let pk = per(PP_P38_PAIR_IDX + k);
            let d0 = f0(2 * k);
            let d1 = f0(2 * k + 1);
            for c in 0..5 {
                s0[c] = s0[c].clone() + pk.clone() * d0[c].clone();
                s1[c] = s1[c].clone() + pk.clone() * d1[c].clone();
            }
        }
        let w0_s = ef_slice::<AB>(local, C_OOD_TMP2);
        let w1_s = ef_slice::<AB>(local, C_OOD_TMP2 + 5);
        let w0 = if mul_t { ext5_mul(&is_trans, &a_pow) } else { a_pow.clone() };
        let w1 = if mul_t { ext5_mul(&is_trans, &ap_n) } else { ap_n.clone() };
        assert_ef_eq(builder, sel.clone(), &ap_n, &ext5_mul(&a_pow, &a_inv));
        assert_ef_eq(builder, sel.clone(), &w0_s, &w0);
        assert_ef_eq(builder, sel.clone(), &w1_s, &w1);
        assert_ef_eq(builder, sel.clone(), &ef_slice::<AB>(local, C_OOD_TMP), &ext5_mul(&w0_s, &s0));
        assert_ef_eq(builder, sel.clone(), &ef_slice::<AB>(local, C_OOD_TMP + 5), &ext5_mul(&w1_s, &s1));
        assert_ef_eq_trans(builder, sel.clone(), &stash_n(bkt), &ext5_add(&stash(bkt), &ext5_add(&ef_slice::<AB>(local, C_OOD_TMP), &ef_slice::<AB>(local, C_OOD_TMP + 5))));
        assert_ef_eq_trans(builder, sel, &ef_slice::<AB>(next, C_OOD_ALPHA_POW), &ext5_mul(&a_pow, &a_inv2));
    };
    pair_ev(per(PP_P38_NF_B), &|j| ext5_sub(&nxt_b(j), &full_out(j)), B_NX_NF, true, builder);
    pair_ev(per(PP_P38_MERK_F), &|j| ext5_sub(&nxt_a(j), &loc_b(j)), B_NX_MERK_FIRST, true, builder);
    pair_ev(per(PP_P38_LOAD_A), &|j| ext5_sub(&nxt_a(j), &full_out(j)), B_EV_LOAD_A_OUT, true, builder);

    // BIND_OUT / CHECK_ROOT (`B_CR` stores `sum a_k * loc_a[j]`; `(1 - dummy)` applied once at `R_FINAL_OOD`!).
    let br_sel = per(PP_P38_BIND_ROOT);
    let mut bo0 = zero_ef.clone();
    let mut la0 = zero_ef.clone();
    let mut bo1 = zero_ef.clone();
    let mut la1 = zero_ef.clone();
    for k in 0..4 {
        let pk = per(PP_P38_PAIR_IDX + k);
        let j0 = 2 * k;
        let j1 = 2 * k + 1;
        let f0 = full_out(j0);
        let f1 = full_out(j1);
        let r0 = loc_a(j0);
        let r1 = loc_a(j1);
        for c in 0..5 {
            bo0[c] = bo0[c].clone() + pk.clone() * f0[c].clone();
            la0[c] = la0[c].clone() + pk.clone() * r0[c].clone();
            bo1[c] = bo1[c].clone() + pk.clone() * f1[c].clone();
            la1[c] = la1[c].clone() + pk.clone() * r1[c].clone();
        }
    }
    let a1 = ap_n.clone();
    let a2 = ef_slice::<AB>(local, C_OOD_TMP);
    let a3 = ef_slice::<AB>(local, C_OOD_TMP + 5);
    assert_ef_eq(builder, br_sel.clone(), &a1, &ext5_mul(&a_pow, &a_inv));
    assert_ef_eq(builder, br_sel.clone(), &a2, &ext5_mul(&a1, &a_inv));
    assert_ef_eq(builder, br_sel.clone(), &a3, &ext5_mul(&a2, &a_inv));
    let t_bo = ext5_add(&ext5_mul(&a_pow, &bo0), &ext5_mul(&a2, &bo1));
    let t_cr = ext5_add(&ext5_mul(&a1, &la0), &ext5_mul(&a3, &la1));
    assert_ef_eq_trans(builder, br_sel.clone(), &stash_n(B_BO), &ext5_add(&stash(B_BO), &t_bo));
    assert_ef_eq_trans(builder, br_sel.clone(), &stash_n(B_CR), &ext5_add(&stash(B_CR), &t_cr));
    assert_ef_eq_trans(builder, br_sel, &ef_slice::<AB>(next, C_OOD_ALPHA_POW), &ext5_mul(&a3, &a_inv));

    // SEED (m=428..432): `PP_PIN_VAL[0..2]` carries `(dcs[2*k], dcs[2*k+1])` per row `k in 0..2`,
    // keeping `sd0`/`sd1` strictly degree 2 (`pk * loc_acc - w_active * dc_per`) so `step2` stays degree 4!
    let mut acc0 = zero_ef.clone();
    let mut acc1 = zero_ef.clone();
    for k in 0..2 {
        let pk = per(PP_P38_PAIR_IDX + k);
        let a0 = loc_acc(2 * k);
        let a1 = loc_acc(2 * k + 1);
        for c in 0..5 {
            acc0[c] = acc0[c].clone() + pk.clone() * a0[c].clone();
            acc1[c] = acc1[c].clone() + pk.clone() * a1[c].clone();
        }
    }
    let sd0 = ext5_sub(&acc0, &ext5_scale_base(&w_active, &per(PP_PIN_VAL)));
    let sd1 = ext5_sub(&acc1, &ext5_scale_base(&w_active, &per(PP_PIN_VAL + 1)));
    step2(builder, per(PP_P38_SEED), sd0, sd1, B_EV_SEED, B_EV_SEED, false);

    // CONS carry bits (stage selected x0, x1 in C_OOD_EXT[0..10] to stay strictly degree <= 4!).
    let cb_idx = [8, 9, 10, 11, 12, 13, 14, 15, 18, 19, 20, 21];
    let cb_sel = per(PP_P38_CONS_BIT);
    let mut x0_s = zero_ef.clone();
    let mut x1_s = zero_ef.clone();
    for k in 0..6 {
        let pk = per(PP_P38_PAIR_IDX + k);
        let x0 = ef_slice::<AB>(local, C_OOD_SIDE + cb_idx[2 * k] * 5);
        let x1 = ef_slice::<AB>(local, C_OOD_SIDE + cb_idx[2 * k + 1] * 5);
        for c in 0..5 {
            x0_s[c] = x0_s[c].clone() + pk.clone() * x0[c].clone();
            x1_s[c] = x1_s[c].clone() + pk.clone() * x1[c].clone();
        }
    }
    let sx0 = ef_slice::<AB>(local, C_OOD_EXT);
    let sx1 = ef_slice::<AB>(local, C_OOD_EXT + 5);
    assert_ef_eq(builder, cb_sel.clone(), &sx0, &x0_s);
    assert_ef_eq(builder, cb_sel.clone(), &sx1, &x1_s);
    let d0 = ext5_mul(&sx0, &ext5_sub(&one_ef, &sx0));
    let d1 = ext5_mul(&sx1, &ext5_sub(&one_ef, &sx1));
    step2(builder, cb_sel, d0, d1, B_EV_CONS, B_EV_CONS, false);

    // CONS limb checks (m=444..448, 2 rows).
    let carry = |ci: usize| -> [E<AB>; 5] {
        let base = ci * 4;
        let p0 = ef_slice::<AB>(local, C_OOD_SIDE + cb_idx[base] * 5);
        let p1 = ef_slice::<AB>(local, C_OOD_SIDE + cb_idx[base + 1] * 5);
        let n0 = ef_slice::<AB>(local, C_OOD_SIDE + cb_idx[base + 2] * 5);
        let n1 = ef_slice::<AB>(local, C_OOD_SIDE + cb_idx[base + 3] * 5);
        ext5_sub(&ext5_add(&p0, &p1), &ext5_add(&n0, &n1))
    };
    let c0 = carry(0);
    let c1 = carry(1);
    let c2 = carry(2);
    let rdx = E::<AB>::from(Val::new(65_536));
    let cl_eq = |l: usize| -> [E<AB>; 5] {
        let cin = match l { 0 => zero_ef.clone(), 1 => c0.clone(), 2 => c1.clone(), _ => c2.clone() };
        let cout = match l { 0 => c0.clone(), 1 => c1.clone(), 2 => c2.clone(), _ => zero_ef.clone() };
        ext5_sub(&ext5_add(&loc_acc(l), &cin), &ext5_scale_base(&cout, &rdx))
    };
    let mut cl0 = zero_ef.clone();
    let mut cl1 = zero_ef.clone();
    for k in 0..2 {
        let pk = per(PP_P38_PAIR_IDX + k);
        let d0 = cl_eq(2 * k);
        let d1 = cl_eq(2 * k + 1);
        for c in 0..5 {
            cl0[c] = cl0[c].clone() + pk.clone() * d0[c].clone();
            cl1[c] = cl1[c].clone() + pk.clone() * d1[c].clone();
        }
    }
    step2(builder, per(PP_P38_CONS_LIMB), cl0, cl1, B_EV_CONS, B_EV_CONS, false);

    // Copy `local.dummy` -> `C_PER_DUMMY` at end of P38 (row R_OOD + P38_END), then hold!
    assert_ef_eq(builder, per(PP_OOD_DUMMY_COPY), &ef_slice::<AB>(local, C_PER_DUMMY), &dummy);
    let hs_out = per(PP_OOD_HOLD_STASH);
    assert_ef_eq_trans(builder, hs_out.clone(), &ef_slice::<AB>(next, C_OOD_CONST_C), &const_c);
    assert_ef_eq_trans(builder, hs_out.clone(), &ef_slice::<AB>(next, C_PER_DUMMY), &ef_slice::<AB>(local, C_PER_DUMMY));
    for b in 0..20 {
        assert_ef_eq_trans(builder, hs_out.clone(), &stash_n(b), &stash(b));
    }
    for k in 0..3 {
        assert_ef_eq_trans(builder, hs_out.clone(), &ef_slice::<AB>(next, C_OOD_EV_ACC + k * 5), &ef_slice::<AB>(local, C_OOD_EV_ACC + k * 5));
        assert_ef_eq_trans(builder, hs_out.clone(), &ef_slice::<AB>(next, C_OOD_EV_ACC2 + k * 5), &ef_slice::<AB>(local, C_OOD_EV_ACC2 + k * 5));
    }
    assert_ef_eq_trans(builder, hs_out, &ef_slice::<AB>(next, C_OOD_Q_ZETA), &q_zeta);

    // 7. R_PER: copy stash -> C_PER_COEFFS, verify stmt8_bind & acc_c, verify final OOD identity!
    let copy_c = per(PP_OOD_COPY_COEFFS);
    for b in 0..18 {
        assert_ef_eq(builder, copy_c.clone(), &ef_slice::<AB>(local, C_PER_COEFFS + b * 5), &stash(b));
    }
    assert_ef_eq(builder, copy_c.clone(), &ef_slice::<AB>(local, C_PER_COEFF_BO), &stash(B_BO));
    assert_ef_eq(builder, copy_c, &ef_slice::<AB>(local, C_PER_COEFF_CR), &stash(B_CR));

    let per_row = per(PP_PER_ROW);
    let per_first = per(PP_PER_FIRST);
    let per_last = per(PP_PER_LAST);
    let per_step = per(PP_PER_STEP);
    let w_i = ef_slice::<AB>(local, C_PER_WORK + 5);

    let mut dot_lin = zero_ef.clone();
    for p in 0..18 {
        let pval = if p < 16 { per(PP_PIN_MASK + p) } else { per(PP_PIN_VAL + (p - 16)) };
        let term = ext5_scale_base(&ef_slice::<AB>(local, C_PER_COEFFS + p * 5), &pval);
        dot_lin = ext5_add(&dot_lin, &term);
    }
    let dl_st = ef_slice::<AB>(local, C_PER_WORK + 10);
    assert_ef_eq(builder, per_row.clone(), &dl_st, &dot_lin);
    let t_lin = ext5_mul(&w_i, &dl_st);
    let acc_c_col = C_PER_ACC_MISC + 30;
    assert_ef_eq(builder, per_first.clone(), &ef_slice::<AB>(local, acc_c_col), &zero_ef);
    assert_ef_eq_trans(builder, per_step.clone(), &ef_slice::<AB>(next, acc_c_col), &ext5_add(&ef_slice::<AB>(local, acc_c_col), &t_lin));
    assert_ef_eq_trans(builder, per_last.clone(), &ef_slice::<AB>(next, acc_c_col), &ext5_add(&ef_slice::<AB>(local, acc_c_col), &t_lin));
    assert_ef_eq_trans(builder, per(PP_HOLD_PER), &ef_slice::<AB>(next, acc_c_col), &ef_slice::<AB>(local, acc_c_col));

    let mut dot_s8 = zero_ef.clone();
    for j in 0..8 {
        let term = ext5_scale_base(&ef_slice::<AB>(local, C_OOD_S8_APOW + j * 5), &per(PP_ABS_MASK + 8 + j));
        dot_s8 = ext5_add(&dot_s8, &term);
    }
    let s8_st = ef_slice::<AB>(local, C_PER_WORK + 15);
    assert_ef_eq(builder, per_row, &s8_st, &dot_s8);
    let t_s8 = ext5_mul(&w_i, &s8_st);
    let s8_col = C_PER_ACC_MISC + 20;
    assert_ef_eq(builder, per_first, &ef_slice::<AB>(local, s8_col), &zero_ef);
    assert_ef_eq_trans(builder, per_step, &ef_slice::<AB>(next, s8_col), &ext5_add(&ef_slice::<AB>(local, s8_col), &t_s8));
    assert_ef_eq(builder, per_last, &ext5_add(&ef_slice::<AB>(local, s8_col), &t_s8), &ef_slice::<AB>(local, C_OOD_CLAIMS + 20));

    // Verify all auxiliary alpha powers on `R_AUX_POWS2` (strictly deg <= 3!).
    let aux2 = per(PP_AUX_POWS2);
    let chk_m = |b: &mut AB, l: [E<AB>; 5], r: [E<AB>; 5], d: [E<AB>; 5]| {
        assert_ef_eq(b, aux2.clone(), &d, &ext5_mul(&l, &r));
    };
    let ai2 = a_inv2.clone();
    let ai4 = ef_slice::<AB>(local, crate::fold_tree::C_ST);
    let ai8 = ef_slice::<AB>(local, crate::fold_tree::C_ST + 5);
    let ai3 = ef_slice::<AB>(local, crate::fold_tree::C_ST + 10);
    let ai7 = ef_slice::<AB>(local, crate::fold_tree::C_ST + 15);
    let al4 = ef_slice::<AB>(local, crate::fold_tree::C_ST + 20);
    let al8 = ef_slice::<AB>(local, crate::fold_tree::C_ST + 25);
    let al16 = ef_slice::<AB>(local, crate::fold_tree::C_ST + 30);
    let al24 = ef_slice::<AB>(local, crate::fold_tree::C_ST + 35);
    let al32 = ef_slice::<AB>(local, crate::fold_tree::C_ST + 40);
    let al64 = ef_slice::<AB>(local, crate::fold_tree::C_ST + 45);
    let al72 = ef_slice::<AB>(local, crate::fold_tree::C_ST + 50);
    chk_m(builder, a_inv.clone(), a_inv.clone(), ai2.clone());
    chk_m(builder, ai2.clone(), ai2.clone(), ai4.clone());
    chk_m(builder, ai4.clone(), ai4.clone(), ai8.clone());
    chk_m(builder, a_inv.clone(), ai2.clone(), ai3.clone());
    chk_m(builder, ai3, ai4, ai7.clone());
    chk_m(builder, ai7, ai8, ef_slice::<AB>(local, C_OOD_A_INV15));
    let al2 = ef_slice::<AB>(local, C_OOD_ALPHA_2);
    chk_m(builder, al2.clone(), al2.clone(), al4.clone());
    chk_m(builder, al4.clone(), al4, al8.clone());
    chk_m(builder, al8.clone(), al8.clone(), al16.clone());
    chk_m(builder, al16, al8.clone(), al24.clone());
    chk_m(builder, ef_slice::<AB>(local, C_ST + 30), ef_slice::<AB>(local, C_ST + 30), al32.clone());
    chk_m(builder, al32.clone(), al32, al64.clone());
    chk_m(builder, al64, al8, al72.clone());
    chk_m(builder, ef_slice::<AB>(local, C_OOD_ALPHA_324), al72, ef_slice::<AB>(local, C_OOD_ALPHA_396));
    chk_m(builder, ef_slice::<AB>(local, C_OOD_ALPHA_324), al24.clone(), ef_slice::<AB>(local, C_OOD_ALPHA_348));
    chk_m(builder, ef_slice::<AB>(local, C_OOD_ALPHA_258), al24, ef_slice::<AB>(local, C_OOD_ALPHA_282));
    chk_m(builder, ef_slice::<AB>(local, C_OOD_ALPHA_444), a_inv.clone(), ef_slice::<AB>(local, C_OOD_ALPHA_443));
    chk_m(builder, ef_slice::<AB>(local, C_OOD_ALPHA_396), a_inv.clone(), ef_slice::<AB>(local, C_OOD_ALPHA_395));
    assert_ef_eq(builder, aux2.clone(), &ef_slice::<AB>(local, C_OOD_S8_APOW + 7 * 5), &ef_slice::<AB>(local, C_OOD_ALPHA_21));
    for j in (0..7).rev() {
        chk_m(
            builder,
            ef_slice::<AB>(local, C_OOD_S8_APOW + (j + 1) * 5),
            al2.clone(),
            ef_slice::<AB>(local, C_OOD_S8_APOW + j * 5),
        );
    }

    // Final OOD identity on `R_FINAL_OOD` (strictly degree <= 3 via `C_PER_STASH_FINAL`!).
    let fin = per(PP_FINAL_OOD);
    let is_full = ext5_add(&ext5_add(&ph_z[0], &ph_z[1]), &ext5_add(&ph_z[3], &ph_z[4]));
    let is_full_ch = ext5_add(&ext5_add(&ph_z[0], &ph_z[1]), &ph_z[3]);
    let s_f0 = ef_slice::<AB>(local, C_PER_STASH_FINAL);
    let s_f1 = ef_slice::<AB>(local, C_PER_STASH_FINAL + 5);
    let s_f2 = ef_slice::<AB>(local, C_PER_STASH_FINAL + 10);
    let s_f3 = ef_slice::<AB>(local, C_PER_STASH_FINAL + 15);
    let s_f4 = ef_slice::<AB>(local, C_PER_STASH_FINAL + 20);
    let s8_bind = ef_slice::<AB>(local, C_OOD_CLAIMS + 20);
    let s8_root = ext5_mul(&a_inv, &s8_bind);
    let ev_bo = ef_slice::<AB>(local, C_OOD_CLAIMS + 10);
    let ev_cr = ef_slice::<AB>(local, C_OOD_CLAIMS + 15);
    let dum_f = ef_slice::<AB>(local, C_PER_DUMMY);
    assert_ef_eq(builder, fin.clone(), &s_f0, &ext5_mul(&is_trans, &is_full_ch));
    assert_ef_eq(builder, fin.clone(), &s_f1, &ext5_mul(&is_trans, &ph_z[2]));
    assert_ef_eq(builder, fin.clone(), &s_f2, &ext5_mul(&ev_cr, &ext5_sub(&one_ef, &dum_f)));
    assert_ef_eq(builder, fin.clone(), &s_f3, &s8_root);
    assert_ef_eq(builder, fin.clone(), &s_f4, &ext5_mul(&ef_slice::<AB>(local, C_OOD_CLAIMS + 30), &q_zeta));
    let mut lhs = ext5_add(&ef_slice::<AB>(local, acc_c_col), &const_c);
    lhs = ext5_add(&lhs, &ext5_mul(&is_full, &ef_slice::<AB>(local, C_OOD_EV_ACC)));
    lhs = ext5_add(&lhs, &ext5_mul(&s_f0, &ef_slice::<AB>(local, C_OOD_EV_ACC + 5)));
    lhs = ext5_add(&lhs, &ext5_mul(&ph_z[2], &ef_slice::<AB>(local, C_OOD_EV_ACC + 10)));
    lhs = ext5_add(&lhs, &ext5_mul(&s_f1, &ef_slice::<AB>(local, C_OOD_EV_ACC2)));
    lhs = ext5_add(&lhs, &ext5_mul(&ev_bo, &ext5_sub(&ef_slice::<AB>(local, C_PER_COEFF_BO), &s8_bind)));
    lhs = ext5_add(&lhs, &ext5_mul(&s_f2, &ext5_sub(&ef_slice::<AB>(local, C_PER_COEFF_CR), &s_f3)));
    assert_ef_eq(builder, fin, &lhs, &s_f4);
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn fill_ood_and_p38_trace(
    values: &mut [Val],
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    _pi_inner: &[u32; 22],
    sp_states: &[([Val; W], [Val; 16], [[Val; crate::batch_air::P_COLS]; 5], [Val; W])],
    alpha: Challenge,
    z_h: Challenge,
    _is_first: Challenge,
    is_trans: Challenge,
    zps_arr: &[Challenge; 8],
    ph_acc: &[Challenge; 5],
    misc_acc: &[Challenge; 4],
    batch_pcols: &[Vec<Val>],
    g_base: Val,
    g_step: Val,
    zeta: Challenge,
    expected_c_zeta: Challenge,
    expected_q_zeta: Challenge,
) -> Result<(), LedgerError> {
    let w = INNER_VERIFIER_WIDTH;
    let put = |values: &mut [Val], r: usize, col: usize, x: Challenge| {
        values[r * w + col..r * w + col + 5].copy_from_slice(&challenge_to_basis(&x));
    };
    let get = |values: &[Val], r: usize, col: usize| -> Challenge {
        basis_to_challenge(core::array::from_fn(|j| values[r * w + col + j]))
    };
    let ext_lin_c = |arr: &mut [Challenge; W]| {
        for c in 0..5 {
            let mut lane: [Val; W] = core::array::from_fn(|j| challenge_to_basis(&arr[j])[c]);
            LinearLayers::external_linear_layer(&mut lane);
            for j in 0..W {
                let mut b = challenge_to_basis(&arr[j]);
                b[c] = lane[j];
                arr[j] = basis_to_challenge(b);
            }
        }
    };
    let int_lin_c = |arr: &mut [Challenge; W]| {
        for c in 0..5 {
            let mut lane: [Val; W] = core::array::from_fn(|j| challenge_to_basis(&arr[j])[c]);
            LinearLayers::internal_linear_layer(&mut lane);
            for j in 0..W {
                let mut b = challenge_to_basis(&arr[j]);
                b[c] = lane[j];
                arr[j] = basis_to_challenge(b);
            }
        }
    };

    let alpha_inv = alpha.inverse();
    let a_inv2 = alpha_inv * alpha_inv;
    let a_inv4 = a_inv2 * a_inv2;
    let a_inv8 = a_inv4 * a_inv4;
    let a_inv3 = alpha_inv * a_inv2;
    let a_inv7 = a_inv3 * a_inv4;
    let a_inv15 = a_inv7 * a_inv8;
    let al2 = alpha * alpha;
    let al4 = al2 * al2;
    let al8 = al4 * al4;
    let al16 = al8 * al8;
    let al24 = al16 * al8;
    let al32 = al16 * al16;
    let al64 = al32 * al32;
    let al72 = al64 * al8;
    let al21 = (al4 * alpha) * al16;
    let al258 = al64.square().square() * al2;
    let al324 = al258 * (al64 * al2);
    let al444 = al324 * ((al64 * al32) * al24);
    let al396 = al324 * al72;
    let al348 = al324 * al24;
    let al282 = al258 * al24;
    let al443 = al444 * alpha_inv;
    let al395 = al396 * alpha_inv;
    let mut s8_apow = [Challenge::ZERO; 8];
    s8_apow[7] = al21;
    for j in (0..7).rev() { s8_apow[j] = s8_apow[j + 1] * al2; }

    // Fill constant auxiliary alpha powers across R_OOD..=R_AUX_POWS2.
    for r in R_OOD..=R_AUX_POWS2 {
        put(values, r, C_OOD_ALPHA_INV, alpha_inv);
        put(values, r, C_OOD_A_INV2, a_inv2);
        put(values, r, C_OOD_A_INV15, a_inv15);
        put(values, r, C_OOD_ALPHA_2, al2);
        put(values, r, C_OOD_ALPHA_21, al21);
        put(values, r, C_OOD_ALPHA_258, al258);
        put(values, r, C_OOD_ALPHA_282, al282);
        put(values, r, C_OOD_ALPHA_324, al324);
        put(values, r, C_OOD_ALPHA_348, al348);
        put(values, r, C_OOD_ALPHA_395, al395);
        put(values, r, C_OOD_ALPHA_396, al396);
        put(values, r, C_OOD_ALPHA_443, al443);
        put(values, r, C_OOD_ALPHA_444, al444);
        for j in 0..8 { put(values, r, C_OOD_S8_APOW + j * 5, s8_apow[j]); }
    }
    // Fill R_AUX_POWS2 scratch C_ST[0..55].
    for (slot, val) in [a_inv4, a_inv8, a_inv3, a_inv7, al4, al8, al16, al24, al32, al64, al72].into_iter().enumerate() {
        put(values, R_AUX_POWS2, C_ST + slot * 5, val);
    }

    let constants = round_constants();
    let begin = constants.beginning_full_round_constants();
    let end = constants.ending_full_round_constants();
    let prc = constants.partial_round_constants();
    let cmap = ood_comp_map();

    let mut ef_part = Challenge::ZERO;
    let mut ood_a = [Challenge::ZERO; 24];
    let mut ood_b = [Challenge::ZERO; 24];
    let mut ood_side = [Challenge::ZERO; 26];
    let mut ood_ns_h = [Challenge::ZERO; 16];
    let mut ood_ns_t = [Challenge::ZERO; 6];
    let mut q_cur = Challenge::ZERO;
    let mut q_zeta = Challenge::ZERO;
    let mut acc_full = Challenge::ZERO;
    let mut acc_full_ch = Challenge::ZERO;
    let mut acc_ph2 = Challenge::ZERO;
    let mut acc_ph2_ch = Challenge::ZERO;
    let mut range_bool = Challenge::ZERO;
    let mut range_sum = Challenge::ZERO;
    let mut p_x3 = Challenge::ZERO;
    let mut a_pow = Challenge::ZERO;
    let mut a_pow_p = Challenge::ZERO;
    let mut const_c = Challenge::ZERO;
    let mut stash = [Challenge::ZERO; 20];

    let ph_z = *ph_acc;
    let rc_c = |r0: Val, r1: Val, r2: Val, r3: Val| -> Challenge {
        ph_z[0] * r0 + ph_z[1] * r1 + ph_z[3] * r2 + ph_z[4] * r3
    };

    for rr in 0..625usize {
        let r = R_OOD + rr;
        let s = 13 + rr / 5;
        let ph = rr % 5;
        let rate = &sp_states[s].1;

        // Snapshot current state into row `r` before row-transition updates!
        put(values, r, C_OOD_EF_PART, ef_part);
        for j in 0..24 {
            put(values, r, C_OOD_A + j * 5, ood_a[j]);
            put(values, r, C_OOD_B + j * 5, ood_b[j]);
        }
        for j in 0..26 { put(values, r, C_OOD_SIDE + j * 5, ood_side[j]); }
        if rr >= 445 && rr <= P38_N2_SETUP {
            for j in 0..16 { put(values, r, C_OOD_FO_TAIL + j * 5, ood_a[8 + j]); }
        }
        if rr >= 446 {
            for j in 0..16 { put(values, r, C_OOD_NS_HEAD + j * 5, ood_ns_h[j]); }
        }
        for j in 0..6 { put(values, r, C_OOD_NS_TAIL + j * 5, ood_ns_t[j]); }
        put(values, r, C_OOD_Q_CUR, q_cur);
        put(values, r, C_OOD_Q_ZETA, q_zeta);
        put(values, r, C_OOD_EV_ACC, acc_full);
        put(values, r, C_OOD_EV_ACC + 5, acc_full_ch);
        put(values, r, C_OOD_EV_ACC + 10, acc_ph2);
        put(values, r, C_OOD_EV_ACC2, acc_ph2_ch);
        put(values, r, C_OOD_EV_ACC2 + 5, range_bool);
        put(values, r, C_OOD_EV_ACC2 + 10, range_sum);
        put(values, r, C_OOD_P_X3, p_x3);
        put(values, r, C_OOD_CONST_C, const_c);
        for b in 0..20 { put(values, r, C_OOD_COEFF_STASH + b * 5, stash[b]); }

        // EF5 stream step.
        let mut cur_ef = Challenge::ZERO;
        if ph < 4 {
            let mut b0 = None;
            if s == 13 && ph == 2 {
                b0 = Some(0usize);
            } else {
                for sl in 0..4usize {
                    let lane = ph * 4 + sl;
                    let gv = if s == 13 {
                        if lane >= 11 { Some(lane - 11) } else { None }
                    } else if s <= 136 {
                        Some(5 + (s - 14) * 16 + lane)
                    } else if lane < 7 {
                        Some(1973 + lane)
                    } else {
                        None
                    };
                    if let Some(g) = gv {
                        if b0.is_none() { b0 = Some((g % 5 + 5 - sl % 5) % 5); }
                    }
                }
            }
            let mut b_ef = [Challenge::ZERO; 4];
            if let Some(b_start) = b0 {
                for sl in 0..4usize {
                    let rv = rate[ph * 4 + sl];
                    let b = if s == 13 && ph == 2 {
                        if sl == 3 { 0 } else { continue; }
                    } else {
                        (b_start + sl) % 5
                    };
                    b_ef[sl] = basis_to_challenge(ext5_mul_x_pow(&challenge_to_basis(&Challenge::from(rv)), b));
                }
            }
            if let Some(ref c) = cmap[rr] {
                let mut comp = ef_part;
                let mut tail = Challenge::ZERO;
                for sl in 0..4 {
                    if sl <= c.sl { comp += b_ef[sl]; } else { tail += b_ef[sl]; }
                }
                cur_ef = comp;
                ef_part = tail;
            } else {
                for sl in 0..4 { ef_part += b_ef[sl]; }
            }
        }
        put(values, r, C_OOD_CUR_EF, cur_ef);

        // Apply element completion role (matching `eval_ood_and_p38` line-for-line!).
        if ph < 4 {
            if let Some(ref c) = cmap[rr] {
                let e = c.e;
                if (10..34).contains(&e) {
                    ood_a.copy_within(1..24, 0);
                    ood_a[23] = cur_ef;
                    ood_b.copy_within(1..24, 0);
                    ood_b[23] = cur_ef;
                    if e < 26 {
                        let t_rb = cur_ef * (Challenge::ONE - cur_ef);
                        put(values, r, C_OOD_TMP, t_rb);
                        range_bool = range_bool * alpha + t_rb;
                        range_sum += cur_ef * Val::new(1u32 << (e - 10));
                    }
                } else if (34..58).contains(&e) {
                    let j = e - 34;
                    if j == 0 { a_pow = al444; a_pow_p = al324; }
                    put(values, r, C_OOD_ALPHA_POW, a_pow);
                    let x = ood_a[0] + rc_c(begin[0][j], begin[2][j], end[0][j], end[2][j]);
                    let x2 = x * x;
                    let c_fa = cur_ef - x2 * x;
                    let e_sq = cur_ef * cur_ef;
                    let push_fa = e_sq * x;
                    put(values, r, C_OOD_TMP, x);
                    put(values, r, C_OOD_TMP + 5, x2);
                    put(values, r, C_OOD_TMP + 10, c_fa);
                    put(values, r, C_OOD_TMP2, e_sq);
                    put(values, r, C_OOD_TMP2 + 5, push_fa);
                    acc_full += a_pow * c_fa;
                    a_pow *= a_inv2;
                    ood_a.copy_within(1..24, 0);
                    ood_a[23] = push_fa;
                } else if (58..82).contains(&e) {
                    let j = e - 58;
                    if j == 0 { a_pow = al443; }
                    put(values, r, C_OOD_ALPHA_POW, a_pow);
                    let c_ap = cur_ef - ood_a[0];
                    put(values, r, C_OOD_TMP, c_ap);
                    acc_full += a_pow * c_ap;
                    a_pow *= a_inv2;
                    ood_a.copy_within(1..24, 0);
                    ood_a[23] = cur_ef;
                    if e == 81 { ext_lin_c(&mut ood_a); }
                } else if (82..106).contains(&e) {
                    let j = e - 82;
                    if j == 0 { a_pow = al396; }
                    put(values, r, C_OOD_ALPHA_POW, a_pow);
                    let y = ood_a[0] + rc_c(begin[1][j], begin[3][j], end[1][j], end[3][j]);
                    let y2 = y * y;
                    let c_y = cur_ef - y2 * y;
                    put(values, r, C_OOD_TMP, y);
                    put(values, r, C_OOD_TMP + 5, y2);
                    put(values, r, C_OOD_TMP + 10, c_y);
                    acc_full += a_pow * c_y;
                    a_pow *= a_inv2;
                    ood_a.copy_within(1..24, 0);
                    ood_a[23] = y;
                    ood_side.copy_within(1..26, 0);
                    ood_side[23] = cur_ef;
                } else if (106..130).contains(&e) {
                    let j = e - 106;
                    if j == 0 { a_pow = al395; }
                    put(values, r, C_OOD_ALPHA_POW, a_pow);
                    let y3 = ood_side[0];
                    let y3_sq = y3 * y3;
                    let c_y6 = cur_ef - y3_sq;
                    let push_fo = cur_ef * ood_a[0];
                    put(values, r, C_OOD_TMP + 5, y3_sq);
                    put(values, r, C_OOD_TMP + 10, c_y6);
                    put(values, r, C_OOD_TMP2 + 5, push_fo);
                    acc_full += a_pow * c_y6;
                    a_pow *= a_inv2;
                    ood_side.copy_within(1..26, 0);
                    ood_a.copy_within(1..24, 0);
                    ood_a[23] = push_fo;
                    if e == 129 { ext_lin_c(&mut ood_a); }
                } else if (130..152).contains(&e) || (154..158).contains(&e) {
                    ood_side.copy_within(1..26, 0);
                    ood_side[25] = cur_ef;
                } else if (163..187).contains(&e) {
                    if e == 163 { a_pow = al348; a_pow_p = al282; }
                    put(values, r, C_OOD_ALPHA_POW, a_pow);
                    put(values, r, C_OOD_ALPHA_P_AUX, a_pow_p);
                    acc_full_ch += a_pow * (cur_ef - ood_a[0]);
                    acc_ph2_ch += a_pow_p * (cur_ef - ood_b[0]);
                    a_pow *= alpha_inv;
                    a_pow_p *= alpha_inv;
                    let first_a = ood_a[0];
                    ood_a.copy_within(1..24, 0);
                    ood_a[23] = first_a;
                    ood_b.copy_within(1..24, 0);
                    ood_b[23] = cur_ef;
                } else if (283..299).contains(&e) {
                    ood_ns_h.copy_within(1..16, 0);
                    ood_ns_h[15] = cur_ef;
                } else if (299..301).contains(&e) || (307..311).contains(&e) {
                    ood_ns_t.copy_within(1..6, 0);
                    ood_ns_t[5] = cur_ef;
                } else if (316..396).contains(&e) {
                    let rel = e - 316;
                    let chunk = rel / 10;
                    let b = rel % 10;
                    if b == 0 {
                        q_cur = cur_ef;
                    } else if b < 4 {
                        q_cur += basis_to_challenge(ext5_mul_x_pow(&challenge_to_basis(&cur_ef), b));
                    } else if b == 4 {
                        let qf = q_cur + basis_to_challenge(ext5_mul_x_pow(&challenge_to_basis(&cur_ef), 4));
                        q_zeta += zps_arr[chunk] * qf;
                    }
                }
                if (34..76).contains(&e) {
                    let rel = e - 34;
                    if rel % 2 == 0 {
                        p_x3 = cur_ef;
                        put(values, r, C_OOD_P_X3, p_x3);
                    } else {
                        let pr = rel / 2;
                        let inp = ood_b[0] + prc[pr];
                        let inp_sq = inp * inp;
                        let px3_sq = p_x3 * p_x3;
                        let pc1 = p_x3 - inp_sq * inp;
                        let pc2 = cur_ef - px3_sq * inp;
                        let p_ap_n = a_pow_p * alpha_inv;
                        put(values, r, C_OOD_EXT, inp);
                        put(values, r, C_OOD_EXT + 5, inp_sq);
                        put(values, r, C_OOD_EXT + 10, px3_sq);
                        put(values, r, C_OOD_EXT + 15, pc1);
                        put(values, r, C_OOD_EXT + 20, pc2);
                        put(values, r, C_OOD_EXT + 25, p_ap_n);
                        put(values, r, C_OOD_ALPHA_P_AUX, a_pow_p);
                        acc_ph2 += a_pow_p * pc1 + p_ap_n * pc2;
                        a_pow_p *= a_inv2;
                        ood_b[0] = cur_ef;
                        int_lin_c(&mut ood_b);
                    }
                }
            }
        }
        // Snapshot `a_pow` / `a_pow_p` on rows where `APOW` wasn't already overwritten above.
        if !(P38_START..P38_END).contains(&rr) {
            if get(values, r, C_OOD_ALPHA_POW) == Challenge::ZERO {
                put(values, r, C_OOD_ALPHA_POW, a_pow);
            }
            if get(values, r, C_OOD_ALPHA_P_AUX) == Challenge::ZERO {
                put(values, r, C_OOD_ALPHA_P_AUX, a_pow_p);
            }
        }

        // Execute P38 rows `490..615` (writes `C_OOD_CONST_C`, `C_OOD_COEFF_STASH`, `C_OOD_EXT`, rotates `ood_b`).
        let dummy = ood_side[16];
        let pb = ood_side[17];
        let chain = network.chain_id();
        let net = Challenge::from(Val::new(u32::from(network.tag_byte())));
        let chi = Challenge::from(Val::new((chain >> 16) & 0xFFFF));
        let clo = Challenge::from(Val::new(chain & 0xFFFF));
        let ahi = misc_acc[1] * Val::new((statement.asset >> 16) & 0xFFFF);
        let alo = misc_acc[1] * Val::new(statement.asset & 0xFFFF);
        let mk_hdr = |tag: u32, meta: Challenge| -> [Challenge; 8] {
            [Challenge::from(Val::new(PROTO_0)), Challenge::from(Val::new(PROTO_1)), Challenge::from(Val::new(tag)), net, chi, clo, meta, Challenge::ONE]
        };
        let step2_fill = |values: &mut [Val], r: usize, a_pow: &mut Challenge, stash: &mut [Challenge; 20], c0: Challenge, c1: Challenge, b0: usize, b1: usize, mul_t: bool| {
            let ap_n = *a_pow * alpha_inv;
            let w0 = if mul_t { is_trans * *a_pow } else { *a_pow };
            let w1 = if mul_t { is_trans * ap_n } else { ap_n };
            let t0 = w0 * c0;
            let t1 = w1 * c1;
            put(values, r, C_OOD_ALPHA_POW, *a_pow);
            put(values, r, C_OOD_APOW_N, ap_n);
            put(values, r, C_OOD_TMP2, w0);
            put(values, r, C_OOD_TMP2 + 5, w1);
            put(values, r, C_OOD_TMP, t0);
            put(values, r, C_OOD_TMP + 5, t1);
            stash[b0] += t0;
            stash[b1] += t1;
            *a_pow *= a_inv2;
        };
        match rr {
            P38_START => {
                a_pow = al258;
                let ap_n = a_pow * alpha_inv;
                let t0 = a_pow * (dummy * (Challenge::ONE - dummy));
                let t1 = ap_n * (pb * (Challenge::ONE - pb));
                put(values, r, C_OOD_ALPHA_POW, a_pow);
                put(values, r, C_OOD_APOW_N, ap_n);
                put(values, r, C_OOD_TMP, t0);
                put(values, r, C_OOD_TMP + 5, t1);
                const_c += t0 + t1;
                a_pow *= a_inv2;
            }
            rr if (P38_KEEP_AB..P38_KEEP_AB + 8).contains(&rr) => {
                let j = rr - P38_KEEP_AB;
                step2_fill(values, r, &mut a_pow, &mut stash, ood_ns_h[j] - ood_side[j], ood_ns_h[8 + j] - ood_side[8 + j], B_KEEP_A, B_KEEP_B, true);
            }
            P38_KEEP_DA => {
                step2_fill(values, r, &mut a_pow, &mut stash, ood_ns_t[0] - dummy, ood_ns_t[2] - ood_side[22], B_KEEP_DUMMY, B_KEEP_ACC, true);
            }
            P38_KEEP_A12 => {
                step2_fill(values, r, &mut a_pow, &mut stash, ood_ns_t[3] - ood_side[23], ood_ns_t[4] - ood_side[24], B_KEEP_ACC, B_KEEP_ACC, true);
            }
            P38_KEEP_A3 => {
                let t0 = is_trans * a_pow;
                put(values, r, C_OOD_ALPHA_POW, a_pow);
                put(values, r, C_OOD_TMP, t0);
                stash[B_KEEP_ACC] += t0 * (ood_ns_t[5] - ood_side[25]);
                a_pow *= alpha_inv;
            }
            P38_RNG_BOOL => {
                let a220 = a_pow * a_inv15;
                let term = a220 * range_bool;
                put(values, r, C_OOD_ALPHA_POW, a_pow);
                put(values, r, C_OOD_TMP, a220);
                put(values, r, C_OOD_TMP + 5, term);
                for b in B_RG0..=B_RG3 { stash[b] += term; }
                a_pow = a220 * alpha_inv;
            }
            P38_RG01 => {
                step2_fill(values, r, &mut a_pow, &mut stash, ood_side[8] - range_sum, ood_side[9] - range_sum, B_RG0, B_RG1, false);
            }
            P38_RG23 => {
                step2_fill(values, r, &mut a_pow, &mut stash, ood_side[10] - range_sum, ood_side[11] - range_sum, B_RG2, B_RG3, false);
            }
            P38_PK_SETUP => {
                let hdr = mk_hdr(OP_TAG_PK, Challenge::from(Val::new(8)));
                let mut st: [Challenge; W] = core::array::from_fn(|j| if j < 8 { ood_ns_h[j] } else if j < 16 { Challenge::ZERO } else { hdr[j - 16] });
                ext_lin_c(&mut st);
                for j in 0..24 { put(values, r + 1, C_OOD_EXT + j * 5, st[j]); }
                put(values, r, C_OOD_ALPHA_POW, a_pow);
            }
            P38_N1I_SETUP => {
                let hdr = mk_hdr(OP_TAG_NOTE, Challenge::from(Val::new(22)));
                let mut st: [Challenge; W] = core::array::from_fn(|j| match j {
                    0 => ahi, 1 => alo, 2..=5 => ood_side[8 + (5 - j)], 6..=13 => ood_a[j - 6], 14..=15 => ood_ns_h[8 + (j - 14)], _ => hdr[j - 16],
                });
                ext_lin_c(&mut st);
                for j in 0..24 { put(values, r + 1, C_OOD_EXT + j * 5, st[j]); }
                put(values, r, C_OOD_ALPHA_POW, a_pow);
            }
            P38_N1O_SETUP => {
                let hdr = mk_hdr(OP_TAG_NOTE, Challenge::from(Val::new(22)));
                let mut st: [Challenge; W] = core::array::from_fn(|j| match j {
                    0 => ahi, 1 => alo, 2..=5 => ood_side[8 + (5 - j)], 6..=13 => ood_side[j - 6], 14..=15 => ood_ns_h[8 + (j - 14)], _ => hdr[j - 16],
                });
                ext_lin_c(&mut st);
                for j in 0..24 { put(values, r + 1, C_OOD_EXT + j * 5, st[j]); }
                put(values, r, C_OOD_ALPHA_POW, a_pow);
            }
            P38_N2_SETUP => {
                let mut st: [Challenge; W] = core::array::from_fn(|j| if j < 6 { ood_a[j] + ood_side[8 + 2 + j] } else { ood_a[j] });
                ext_lin_c(&mut st);
                for j in 0..24 { put(values, r + 1, C_OOD_EXT + j * 5, st[j]); }
                put(values, r, C_OOD_ALPHA_POW, a_pow);
            }
            P38_NF_SETUP => {
                let hdr = mk_hdr(OP_TAG_NULLIFIER, Challenge::from(Val::new(16)));
                let mut st: [Challenge; W] = core::array::from_fn(|j| if j < 8 { ood_side[j] } else if j < 16 { ood_ns_h[8 + (j - 8)] } else { hdr[j - 16] });
                ext_lin_c(&mut st);
                for j in 0..24 { put(values, r + 1, C_OOD_EXT + j * 5, st[j]); }
                put(values, r, C_OOD_ALPHA_POW, a_pow);
            }
            P38_MERK_SETUP => {
                let meta = Challenge::from(Val::new(16u32 << 8)) + misc_acc[0];
                let hdr = mk_hdr(OP_TAG_MERKLE_NODE, meta);
                let pb_n = ood_ns_t[1];
                let om_pb = Challenge::ONE - pb_n;
                let mut st: [Challenge; W] = core::array::from_fn(|j| {
                    if j < 8 { pb_n * ood_ns_h[8 + j] + om_pb * ood_ns_h[j] }
                    else if j < 16 { let jj = j - 8; pb_n * ood_ns_h[jj] + om_pb * ood_ns_h[8 + jj] }
                    else { hdr[j - 16] }
                });
                ext_lin_c(&mut st);
                for j in 0..24 { put(values, r + 1, C_OOD_EXT + j * 5, st[j]); }
                put(values, r, C_OOD_ALPHA_POW, a_pow);
            }
            rr if (P38_PK_ROT..P38_PK_ROT + 12).contains(&rr)
                || (P38_N1I_ROT..P38_N1I_ROT + 12).contains(&rr)
                || (P38_N1O_ROT..P38_N1O_ROT + 12).contains(&rr)
                || (P38_N2_ROT..P38_N2_ROT + 12).contains(&rr)
                || (P38_NF_ROT..P38_NF_ROT + 12).contains(&rr)
                || (P38_MERK_ROT..P38_MERK_ROT + 12).contains(&rr) =>
            {
                let bkt = if rr < P38_N1I_ROT { B_NX_PK } else if rr < P38_N1O_ROT { B_NX_N1I } else if rr < P38_N2_ROT { B_NX_N1O } else if rr < P38_NF_ROT { B_NX_N2 } else if rr < P38_MERK_ROT { B_NX_NF } else { B_NX_MERK };
                let e0 = get(values, r, C_OOD_EXT);
                let e1 = get(values, r, C_OOD_EXT + 5);
                step2_fill(values, r, &mut a_pow, &mut stash, ood_b[0] - e0, ood_b[1] - e1, bkt, bkt, true);
                let mut ex: [Challenge; 24] = core::array::from_fn(|j| get(values, r, C_OOD_EXT + j * 5));
                ex.rotate_left(2);
                for j in 0..24 { put(values, r + 1, C_OOD_EXT + j * 5, ex[j]); }
                ood_b.rotate_left(2);
            }
            rr if (P38_N1I_AUX..P38_N1I_AUX + 4).contains(&rr) => {
                let l = rr - P38_N1I_AUX;
                let ap_n = a_pow * alpha_inv;
                let bl = ood_side[8 + l];
                let d1 = ood_ns_t[2 + l] - (ood_side[22 + l] + bl);
                let ia = is_trans * ap_n;
                let t0 = a_pow * (dummy * bl);
                let t1 = ia * d1;
                put(values, r, C_OOD_EXT, bl);
                put(values, r, C_OOD_EXT + 5, d1);
                put(values, r, C_OOD_EXT + 10, ia);
                put(values, r, C_OOD_ALPHA_POW, a_pow);
                put(values, r, C_OOD_APOW_N, ap_n);
                put(values, r, C_OOD_TMP, t0);
                put(values, r, C_OOD_TMP + 5, t1);
                stash[B_NX_N1I] += t0 + t1;
                a_pow *= a_inv2;
            }
            rr if (P38_N1O_AUX..P38_N1O_AUX + 2).contains(&rr) => {
                let k = rr - P38_N1O_AUX;
                let d0 = ood_ns_t[2 + 2 * k] - (ood_side[22 + 2 * k] - ood_side[8 + 2 * k]);
                let d1 = ood_ns_t[2 + 2 * k + 1] - (ood_side[22 + 2 * k + 1] - ood_side[8 + 2 * k + 1]);
                step2_fill(values, r, &mut a_pow, &mut stash, d0, d1, B_NX_N1O, B_NX_N1O, true);
            }
            rr if (P38_NF_B..P38_NF_B + 4).contains(&rr) => {
                let k = rr - P38_NF_B;
                step2_fill(values, r, &mut a_pow, &mut stash, ood_ns_h[8 + 2 * k] - ood_a[2 * k], ood_ns_h[8 + 2 * k + 1] - ood_a[2 * k + 1], B_NX_NF, B_NX_NF, true);
            }
            rr if (P38_MERK_F..P38_MERK_F + 4).contains(&rr) => {
                let k = rr - P38_MERK_F;
                step2_fill(values, r, &mut a_pow, &mut stash, ood_ns_h[2 * k] - ood_side[8 + 2 * k], ood_ns_h[2 * k + 1] - ood_side[8 + 2 * k + 1], B_NX_MERK_FIRST, B_NX_MERK_FIRST, true);
            }
            rr if (P38_LOAD_A..P38_LOAD_A + 4).contains(&rr) => {
                let k = rr - P38_LOAD_A;
                step2_fill(values, r, &mut a_pow, &mut stash, ood_ns_h[2 * k] - ood_a[2 * k], ood_ns_h[2 * k + 1] - ood_a[2 * k + 1], B_EV_LOAD_A_OUT, B_EV_LOAD_A_OUT, true);
            }
            rr if (P38_BIND_ROOT..P38_BIND_ROOT + 4).contains(&rr) => {
                let k = rr - P38_BIND_ROOT;
                let a1 = a_pow * alpha_inv;
                let a2 = a1 * alpha_inv;
                let a3 = a2 * alpha_inv;
                put(values, r, C_OOD_ALPHA_POW, a_pow);
                put(values, r, C_OOD_APOW_N, a1);
                put(values, r, C_OOD_TMP, a2);
                put(values, r, C_OOD_TMP + 5, a3);
                stash[B_BO] += a_pow * ood_a[2 * k] + a2 * ood_a[2 * k + 1];
                stash[B_CR] += a1 * ood_side[2 * k] + a3 * ood_side[2 * k + 1];
                a_pow = a3 * alpha_inv;
            }
            rr if (P38_SEED..P38_SEED + 2).contains(&rr) => {
                let k = rr - P38_SEED;
                let dcs = delta_words(statement);
                let r0 = ood_side[22 + 2 * k] - misc_acc[1] * dcs[2 * k];
                let r1 = ood_side[22 + 2 * k + 1] - misc_acc[1] * dcs[2 * k + 1];
                step2_fill(values, r, &mut a_pow, &mut stash, r0, r1, B_EV_SEED, B_EV_SEED, false);
            }
            rr if (P38_CONS_BIT..P38_CONS_BIT + 6).contains(&rr) => {
                let cb_idx = [8, 9, 10, 11, 12, 13, 14, 15, 18, 19, 20, 21];
                let k = rr - P38_CONS_BIT;
                let x0 = ood_side[cb_idx[2 * k]];
                let x1 = ood_side[cb_idx[2 * k + 1]];
                put(values, r, C_OOD_EXT, x0);
                put(values, r, C_OOD_EXT + 5, x1);
                step2_fill(values, r, &mut a_pow, &mut stash, x0 * (Challenge::ONE - x0), x1 * (Challenge::ONE - x1), B_EV_CONS, B_EV_CONS, false);
            }
            rr if (P38_CONS_LIMB..P38_CONS_LIMB + 2).contains(&rr) => {
                let cb_idx = [8, 9, 10, 11, 12, 13, 14, 15, 18, 19, 20, 21];
                let carry = |ci: usize| -> Challenge {
                    let b = ci * 4;
                    (ood_side[cb_idx[b]] + ood_side[cb_idx[b + 1]]) - (ood_side[cb_idx[b + 2]] + ood_side[cb_idx[b + 3]])
                };
                let cs = [carry(0), carry(1), carry(2)];
                let rdx = Val::new(65_536);
                let cl_eq = |l: usize| -> Challenge {
                    let cin = if l == 0 { Challenge::ZERO } else { cs[l - 1] };
                    let cout = if l == 3 { Challenge::ZERO } else { cs[l] };
                    ood_side[22 + l] + cin - cout * rdx
                };
                let k = rr - P38_CONS_LIMB;
                step2_fill(values, r, &mut a_pow, &mut stash, cl_eq(2 * k), cl_eq(2 * k + 1), B_EV_CONS, B_EV_CONS, false);
            }
            _ => {}
        }
    }

    if q_zeta != expected_q_zeta {
        return Err(LedgerError::InvalidStarkProof);
    }
    put(values, R_OOD + P38_END, C_OOD_ALPHA_POW, a_pow);

    // Hold outputs from R_OOD+P38_END..=R_FINAL_OOD.
    let dum_val = ood_side[16];
    for r in R_OOD + P38_END..=R_FINAL_OOD {
        put(values, r, C_PER_DUMMY, dum_val);
        put(values, r, C_OOD_CONST_C, const_c);
        for b in 0..20 { put(values, r, C_OOD_COEFF_STASH + b * 5, stash[b]); }
        put(values, r, C_OOD_EV_ACC, acc_full);
        put(values, r, C_OOD_EV_ACC + 5, acc_full_ch);
        put(values, r, C_OOD_EV_ACC + 10, acc_ph2);
        put(values, r, C_OOD_EV_ACC2, acc_ph2_ch);
        put(values, r, C_OOD_EV_ACC2 + 5, range_bool);
        put(values, r, C_OOD_EV_ACC2 + 10, range_sum);
        put(values, r, C_OOD_Q_ZETA, q_zeta);
    }

    // Fill R_PER `C_PER_COEFFS`, `acc_c`, and `stmt8_bind`!
    let mut acc_c = Challenge::ZERO;
    let mut s8_bind = Challenge::ZERO;
    let denom_inv = Val::from_usize(512).inverse();
    let mut cur_g = g_base;
    for i in 0..512usize {
        let r = R_PER + i;
        for b in 0..18 { put(values, r, C_PER_COEFFS + b * 5, stash[b]); }
        put(values, r, C_PER_COEFF_BO, stash[B_BO]);
        put(values, r, C_PER_COEFF_CR, stash[B_CR]);
        put(values, r, C_PER_ACC_MISC + 20, s8_bind);
        put(values, r, C_PER_ACC_MISC + 30, acc_c);
        let diff_inv = (zeta - Challenge::from(cur_g)).inverse();
        let w_i = z_h * diff_inv * Challenge::from(cur_g * denom_inv);
        let mut dot_lin = Challenge::ZERO;
        for p in 0..18 { dot_lin += stash[p] * batch_pcols[PER_LINEAR_PCOLS[p]][i]; }
        let mut dot_s8 = Challenge::ZERO;
        for j in 0..8 { dot_s8 += s8_apow[j] * batch_pcols[P_STMT8 + j][i]; }
        put(values, r, C_PER_WORK + 10, dot_lin);
        put(values, r, C_PER_WORK + 15, dot_s8);
        acc_c += w_i * dot_lin;
        s8_bind += w_i * dot_s8;
        cur_g *= g_step;
    }
    for r in R_OOD..=R_AUX_POWS2 {
        put(values, r, C_OOD_CLAIMS + 20, s8_bind);
    }
    for r in R_PER + 512..=R_FINAL_OOD {
        put(values, r, C_PER_ACC_MISC + 30, acc_c);
        for b in 0..18 { put(values, r, C_PER_COEFFS + b * 5, stash[b]); }
        put(values, r, C_PER_COEFF_BO, stash[B_BO]);
        put(values, r, C_PER_COEFF_CR, stash[B_CR]);
    }

    let is_full = ph_z[0] + ph_z[1] + ph_z[3] + ph_z[4];
    let is_full_ch = ph_z[0] + ph_z[1] + ph_z[3];
    let s_f0 = is_trans * is_full_ch;
    let s_f1 = is_trans * ph_z[2];
    let s_f2 = misc_acc[3] * (Challenge::ONE - dum_val);
    let s_f3 = alpha_inv * s8_bind;
    let s_f4 = z_h * q_zeta;
    put(values, R_FINAL_OOD, C_PER_STASH_FINAL, s_f0);
    put(values, R_FINAL_OOD, C_PER_STASH_FINAL + 5, s_f1);
    put(values, R_FINAL_OOD, C_PER_STASH_FINAL + 10, s_f2);
    put(values, R_FINAL_OOD, C_PER_STASH_FINAL + 15, s_f3);
    put(values, R_FINAL_OOD, C_PER_STASH_FINAL + 20, s_f4);
    let lhs = acc_c
        + const_c
        + is_full * acc_full
        + s_f0 * acc_full_ch
        + ph_z[2] * acc_ph2
        + s_f1 * acc_ph2_ch
        + misc_acc[2] * (stash[B_BO] - s8_bind)
        + s_f2 * (stash[B_CR] - s_f3);
    if lhs != expected_c_zeta || lhs != s_f4 {
        return Err(LedgerError::InvalidStarkProof);
    }
    Ok(())
}
