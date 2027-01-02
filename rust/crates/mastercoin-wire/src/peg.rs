//! Protocol-level pegged currency wire types and parameter validation
//! matching `doc/mastercoin/PEG-DESIGN.md` §3 and §5 (issue #38).

use crate::error::WireError;

/// Maximum number of oracles permitted in a Phase B oracle set (`PEG-DESIGN.md` §3).
pub const MAX_PEG_ORACLES: usize = 15;

/// Minimum Phase B coverage buffer in basis points (100% = 10,000 bps).
pub const MIN_COVERAGE_BUFFER_BPS: u16 = 10_000;

/// Peg operating mode (`PEG-DESIGN.md` §3): immutable after creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PegMode {
    /// Phase A: in-kind redemption at a fixed bond-to-pegged ratio (zero oracles).
    PhaseA = 1,
    /// Phase B: USD parity using a t-of-n oracle heartbeat.
    PhaseB = 2,
}

impl PegMode {
    pub fn from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            1 => Ok(PegMode::PhaseA),
            2 => Ok(PegMode::PhaseB),
            other => Err(WireError::InvalidPayload(format!(
                "invalid peg_mode {} (expected 1 or 2)",
                other
            ))),
        }
    }
}

/// Action byte for Type 60 (`BondWithdraw`, `PEG-DESIGN.md` §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BondWithdrawAction {
    Request = 0,
    Execute = 1,
    Cancel = 2,
}

impl BondWithdrawAction {
    pub fn from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            0 => Ok(BondWithdrawAction::Request),
            1 => Ok(BondWithdrawAction::Execute),
            2 => Ok(BondWithdrawAction::Cancel),
            other => Err(WireError::InvalidPayload(format!(
                "invalid bond withdraw action {} (expected 0, 1, or 2)",
                other
            ))),
        }
    }
}

/// Optional trailing peg-flag block on Type 54 (`IssuanceManaged`, `PEG-DESIGN.md` §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PegConfig {
    pub mode: PegMode,
    pub bond_property: u32,
    pub ratio_num: u64,
    pub ratio_den: u64,
    pub coverage_buffer_bps: u16,
    pub epoch_blocks: u16,
    pub min_redeem: u64,
    pub withdraw_delay_blocks: u16,
    pub oracle_threshold: u8,
    pub oracles: Vec<String>,
}

pub(crate) fn validate_oracle_address_cstr(addr: &str) -> Result<(), WireError> {
    if addr.is_empty()
        || addr.len() >= 256
        || !addr
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b',' && b != b'|')
    {
        return Err(WireError::InvalidPayload(
            "oracle address must be 1..=255 printable non-whitespace ASCII bytes excluding ',' and '|'"
                .into(),
        ));
    }
    Ok(())
}

impl PegConfig {
    /// Validate structural invariants from `PEG-DESIGN.md` §3 and `src/omnicore/tx.cpp:833-888`.
    pub fn validate(&self) -> Result<(), WireError> {
        const MAX_INT_8_BYTES: u64 = i64::MAX as u64;
        if self.bond_property == 0 {
            return Err(WireError::InvalidPayload(
                "bond_property must be > 0".into(),
            ));
        }
        if self.epoch_blocks == 0 {
            return Err(WireError::InvalidPayload("epoch_blocks must be > 0".into()));
        }
        if self.min_redeem == 0 || self.min_redeem > MAX_INT_8_BYTES {
            return Err(WireError::InvalidPayload(
                "min_redeem must be in 1..=MAX_INT_8_BYTES".into(),
            ));
        }
        if self.withdraw_delay_blocks == 0 {
            return Err(WireError::InvalidPayload(
                "withdraw_delay_blocks must be > 0".into(),
            ));
        }
        match self.mode {
            PegMode::PhaseA => {
                if self.epoch_blocks < 2 {
                    return Err(WireError::InvalidPayload(
                        "Phase A requires epoch_blocks >= 2".into(),
                    ));
                }
                if self.ratio_num == 0
                    || self.ratio_den == 0
                    || self.ratio_num > MAX_INT_8_BYTES
                    || self.ratio_den > MAX_INT_8_BYTES
                {
                    return Err(WireError::InvalidPayload(
                        "Phase A requires ratio_num and ratio_den in 1..=MAX_INT_8_BYTES".into(),
                    ));
                }
                if self.coverage_buffer_bps != 0 {
                    return Err(WireError::InvalidPayload(
                        "Phase A requires coverage_buffer_bps == 0".into(),
                    ));
                }
                if self.oracle_threshold != 0 || !self.oracles.is_empty() {
                    return Err(WireError::InvalidPayload(
                        "Phase A requires oracle_threshold == 0 and no oracles".into(),
                    ));
                }
            }
            PegMode::PhaseB => {
                if !(3..=144).contains(&self.epoch_blocks) {
                    return Err(WireError::InvalidPayload(
                        "Phase B requires epoch_blocks in 3..=144".into(),
                    ));
                }
                if self.ratio_num != 0 || self.ratio_den != 0 {
                    return Err(WireError::InvalidPayload(
                        "Phase B requires ratio_num == 0 and ratio_den == 0".into(),
                    ));
                }
                if self.coverage_buffer_bps < MIN_COVERAGE_BUFFER_BPS {
                    return Err(WireError::InvalidPayload(
                        "Phase B requires coverage_buffer_bps >= 10000".into(),
                    ));
                }
                let n = self.oracles.len();
                if n == 0 || n > MAX_PEG_ORACLES {
                    return Err(WireError::InvalidPayload(format!(
                        "Phase B oracle_count {} must be in 1..={}",
                        n, MAX_PEG_ORACLES
                    )));
                }
                if self.oracle_threshold == 0 || (self.oracle_threshold as usize) > n {
                    return Err(WireError::InvalidPayload(format!(
                        "Phase B oracle_threshold {} must be in 1..={}",
                        self.oracle_threshold, n
                    )));
                }
                for (i, addr) in self.oracles.iter().enumerate() {
                    validate_oracle_address_cstr(addr)?;
                    for prev in &self.oracles[..i] {
                        if prev == addr {
                            return Err(WireError::InvalidPayload(
                                "duplicate oracle address in PegConfig".into(),
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Append the big-endian Type 54 trailing block (`PEG-DESIGN.md` §3) to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(1u8); // peg_flag == 1
        out.push(self.mode as u8);
        out.extend_from_slice(&self.bond_property.to_be_bytes());
        out.extend_from_slice(&self.ratio_num.to_be_bytes());
        out.extend_from_slice(&self.ratio_den.to_be_bytes());
        out.extend_from_slice(&self.coverage_buffer_bps.to_be_bytes());
        out.extend_from_slice(&self.epoch_blocks.to_be_bytes());
        out.extend_from_slice(&self.min_redeem.to_be_bytes());
        out.extend_from_slice(&self.withdraw_delay_blocks.to_be_bytes());
        out.push(self.oracle_threshold);
        let count = self.oracles.len().min(MAX_PEG_ORACLES);
        out.push(count as u8);
        for addr in &self.oracles[..count] {
            let clean = addr.split('\0').next().unwrap_or("");
            out.extend_from_slice(clean.as_bytes());
            out.push(0x00);
        }
    }

    /// Decode the Type 54 trailing block starting at `data[pos..]`, enforcing zero trailing garbage.
    pub fn decode_exact(data: &[u8], pos: &mut usize) -> Result<Self, WireError> {
        let rem = data.len().saturating_sub(*pos);
        // Fixed portion before oracle strings is 1+1+4+8+8+2+2+8+2+1+1 = 38 bytes
        if rem < 38 {
            return Err(WireError::UnexpectedEof);
        }
        let peg_flag = data[*pos];
        *pos += 1;
        if peg_flag != 1 {
            return Err(WireError::InvalidPayload(format!(
                "invalid peg_flag {} (must be 1)",
                peg_flag
            )));
        }
        let mode = PegMode::from_u8(data[*pos])?;
        *pos += 1;

        let bond_property =
            u32::from_be_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]]);
        *pos += 4;
        let ratio_num = u64::from_be_bytes([
            data[*pos],
            data[*pos + 1],
            data[*pos + 2],
            data[*pos + 3],
            data[*pos + 4],
            data[*pos + 5],
            data[*pos + 6],
            data[*pos + 7],
        ]);
        *pos += 8;
        let ratio_den = u64::from_be_bytes([
            data[*pos],
            data[*pos + 1],
            data[*pos + 2],
            data[*pos + 3],
            data[*pos + 4],
            data[*pos + 5],
            data[*pos + 6],
            data[*pos + 7],
        ]);
        *pos += 8;
        let coverage_buffer_bps = u16::from_be_bytes([data[*pos], data[*pos + 1]]);
        *pos += 2;
        let epoch_blocks = u16::from_be_bytes([data[*pos], data[*pos + 1]]);
        *pos += 2;
        let min_redeem = u64::from_be_bytes([
            data[*pos],
            data[*pos + 1],
            data[*pos + 2],
            data[*pos + 3],
            data[*pos + 4],
            data[*pos + 5],
            data[*pos + 6],
            data[*pos + 7],
        ]);
        *pos += 8;
        let withdraw_delay_blocks = u16::from_be_bytes([data[*pos], data[*pos + 1]]);
        *pos += 2;
        let oracle_threshold = data[*pos];
        *pos += 1;
        let oracle_count = data[*pos] as usize;
        *pos += 1;

        if oracle_count > MAX_PEG_ORACLES {
            return Err(WireError::InvalidPayload(format!(
                "oracle_count {} exceeds max {}",
                oracle_count, MAX_PEG_ORACLES
            )));
        }

        let mut oracles = Vec::with_capacity(oracle_count);
        for _ in 0..oracle_count {
            let start = *pos;
            while *pos < data.len() && data[*pos] != 0 {
                *pos += 1;
            }
            if *pos >= data.len() {
                return Err(WireError::InvalidPayload(
                    "unterminated oracle address string".into(),
                ));
            }
            let s = std::str::from_utf8(&data[start..*pos])
                .map_err(|_| {
                    WireError::InvalidPayload("invalid UTF-8 in oracle address string".into())
                })?
                .to_owned();
            *pos += 1;
            oracles.push(s);
        }

        if *pos != data.len() {
            return Err(WireError::InvalidPayload(format!(
                "trailing {} garbage bytes after peg trailing block",
                data.len() - *pos
            )));
        }

        let cfg = PegConfig {
            mode,
            bond_property,
            ratio_num,
            ratio_den,
            coverage_buffer_bps,
            epoch_blocks,
            min_redeem,
            withdraw_delay_blocks,
            oracle_threshold,
            oracles,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_phase_a(epoch_blocks: u16) -> PegConfig {
        PegConfig {
            mode: PegMode::PhaseA,
            bond_property: 1,
            ratio_num: 1,
            ratio_den: 1,
            coverage_buffer_bps: 0,
            epoch_blocks,
            min_redeem: 1_000,
            withdraw_delay_blocks: 10,
            oracle_threshold: 0,
            oracles: Vec::new(),
        }
    }

    fn sample_phase_b(epoch_blocks: u16, oracles: Vec<String>) -> PegConfig {
        PegConfig {
            mode: PegMode::PhaseB,
            bond_property: 3,
            ratio_num: 0,
            ratio_den: 0,
            coverage_buffer_bps: 12_000,
            epoch_blocks,
            min_redeem: 1_000,
            withdraw_delay_blocks: 144,
            oracle_threshold: 1,
            oracles,
        }
    }

    #[test]
    fn test_epoch_blocks_and_oracle_cstr_bounds_match_tx_cpp() {
        // Phase A: epoch_blocks >= 2 (tx.cpp:842)
        assert!(sample_phase_a(0).validate().is_err());
        assert!(sample_phase_a(1).validate().is_err());
        assert!(sample_phase_a(2).validate().is_ok());
        assert!(sample_phase_a(1000).validate().is_ok());

        // Phase B: epoch_blocks in 3..=144 (tx.cpp:854)
        let valid_oracle = vec!["tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string()];
        assert!(sample_phase_b(0, valid_oracle.clone()).validate().is_err());
        assert!(sample_phase_b(1, valid_oracle.clone()).validate().is_err());
        assert!(sample_phase_b(2, valid_oracle.clone()).validate().is_err());
        assert!(sample_phase_b(3, valid_oracle.clone()).validate().is_ok());
        assert!(sample_phase_b(144, valid_oracle.clone()).validate().is_ok());
        assert!(sample_phase_b(145, valid_oracle).validate().is_err());

        // Oracle address bounds: 1..=255 printable ASCII excluding whitespace, ',', and '|'
        assert!(sample_phase_b(6, vec!["a".repeat(255)]).validate().is_ok());
        for bad in [
            String::new(),
            "a".repeat(256),
            "tb1q has space".into(),
            "tb1q\ttab".into(),
            "tb1q\nnewline".into(),
            "tb1q,comma".into(),
            "tb1q|pipe".into(),
            "tb1q\x7fdel".into(),
            "tb1q_non_ascii_é".into(),
        ] {
            assert!(
                sample_phase_b(6, vec![bad.clone()]).validate().is_err(),
                "must reject invalid oracle string {bad:?}"
            );
        }

        // Raw invalid UTF-8 byte (0xff) in encoded PegConfig oracle C-string must fail decode_exact
        let mut raw = Vec::new();
        sample_phase_b(6, vec!["tb1qvalid".into()]).encode_into(&mut raw);
        let nul_pos = raw.len() - 1;
        raw[nul_pos - 1] = 0xff;
        let mut pos = 0;
        assert!(PegConfig::decode_exact(&raw, &mut pos).is_err());
    }
}
