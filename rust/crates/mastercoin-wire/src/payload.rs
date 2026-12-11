//! Omni/Mastercoin payload encoders and decoders matching `src/omnicore/createpayload.cpp`
//! byte-for-byte.

use crate::address::Address;
use crate::error::WireError;

/// Standard Omni message type constants (`src/omnicore/omnicore.h`).
pub mod tx_type {
    pub const SIMPLE_SEND: u16 = 0;
    pub const SEND_TO_OWNERS: u16 = 3;
    pub const SEND_ALL: u16 = 4;
    pub const SEND_NONFUNGIBLE: u16 = 5;
    pub const SEND_TO_MANY: u16 = 7;
    pub const DEX_SELL: u16 = 20;
    pub const DEX_ACCEPT: u16 = 22;
    pub const METADEX_TRADE: u16 = 25;
    pub const METADEX_CANCEL_PRICE: u16 = 26;
    pub const METADEX_CANCEL_PAIR: u16 = 27;
    pub const METADEX_CANCEL_ECOSYSTEM: u16 = 28;
    pub const ISSUANCE_FIXED: u16 = 50;
    pub const ISSUANCE_VARIABLE: u16 = 51;
    pub const CLOSE_CROWDSALE: u16 = 53;
    pub const ISSUANCE_MANAGED: u16 = 54;
    pub const GRANT: u16 = 55;
    pub const REVOKE: u16 = 56;
    pub const CHANGE_ISSUER: u16 = 70;
    pub const ENABLE_FREEZING: u16 = 71;
    pub const DISABLE_FREEZING: u16 = 72;
    pub const ADD_DELEGATE: u16 = 73;
    pub const REMOVE_DELEGATE: u16 = 74;
    pub const FREEZE_TOKENS: u16 = 185;
    pub const UNFREEZE_TOKENS: u16 = 186;
    pub const ANYDATA: u16 = 200;
    pub const SET_NONFUNGIBLE_DATA: u16 = 201;
    pub const DEACTIVATE_FEATURE: u16 = 65533;
    pub const ACTIVATE_FEATURE: u16 = 65534;
    pub const OMNICORE_ALERT: u16 = 65535;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OmniPayload {
    SimpleSend {
        property_id: u32,
        amount: u64,
    },
    SendToOwners {
        property_id: u32,
        amount: u64,
        distribution_property: u32,
    },
    SendAll {
        ecosystem: u8,
    },
    SendNonFungible {
        property_id: u32,
        token_start: u64,
        token_end: u64,
    },
    SendToMany {
        property_id: u32,
        outputs: Vec<(u8, u64)>,
    },
    DexSell {
        property_id: u32,
        amount_for_sale: u64,
        amount_desired: u64,
        time_limit: u8,
        min_fee: u64,
        sub_action: u8,
    },
    DexAccept {
        property_id: u32,
        amount: u64,
    },
    MetaDexTrade {
        property_for_sale: u32,
        amount_for_sale: u64,
        property_desired: u32,
        amount_desired: u64,
    },
    MetaDexCancelPrice {
        property_for_sale: u32,
        amount_for_sale: u64,
        property_desired: u32,
        amount_desired: u64,
    },
    MetaDexCancelPair {
        property_for_sale: u32,
        property_desired: u32,
    },
    MetaDexCancelEcosystem {
        ecosystem: u8,
    },
    IssuanceFixed {
        ecosystem: u8,
        property_type: u16,
        previous_property_id: u32,
        category: String,
        subcategory: String,
        name: String,
        url: String,
        data: String,
        amount: u64,
    },
    IssuanceVariable {
        ecosystem: u8,
        property_type: u16,
        previous_property_id: u32,
        category: String,
        subcategory: String,
        name: String,
        url: String,
        data: String,
        property_id_desired: u32,
        amount_per_unit: u64,
        deadline: u64,
        early_bonus: u8,
        issuer_percentage: u8,
    },
    CloseCrowdsale {
        property_id: u32,
    },
    IssuanceManaged {
        ecosystem: u8,
        property_type: u16,
        previous_property_id: u32,
        category: String,
        subcategory: String,
        name: String,
        url: String,
        data: String,
    },
    Grant {
        property_id: u32,
        amount: u64,
        info: String,
    },
    Revoke {
        property_id: u32,
        amount: u64,
        memo: String,
    },
    ChangeIssuer {
        property_id: u32,
    },
    EnableFreezing {
        property_id: u32,
    },
    DisableFreezing {
        property_id: u32,
    },
    AddDelegate {
        property_id: u32,
    },
    RemoveDelegate {
        property_id: u32,
    },
    FreezeTokens {
        property_id: u32,
        amount: u64,
        address_bytes: [u8; 21],
    },
    UnfreezeTokens {
        property_id: u32,
        amount: u64,
        address_bytes: [u8; 21],
    },
    AnyData {
        data: Vec<u8>,
    },
    SetNonFungibleData {
        property_id: u32,
        token_start: u64,
        token_end: u64,
        issuer: u8,
        data: String,
    },
    DeactivateFeature {
        feature_id: u16,
    },
    ActivateFeature {
        feature_id: u16,
        activation_block: u32,
        min_client_version: u32,
    },
    OmniCoreAlert {
        alert_type: u16,
        expiry_value: u32,
        message: String,
    },
    Unknown {
        version: u16,
        tx_type: u16,
        body: Vec<u8>,
    },
}

fn push_cstr_truncated(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = bytes.len().min(255);
    out.extend_from_slice(&bytes[..len]);
    out.push(0x00);
}

fn read_u16_be(data: &[u8], pos: &mut usize) -> Result<u16, WireError> {
    if *pos + 2 > data.len() {
        return Err(WireError::UnexpectedEof);
    }
    let v = u16::from_be_bytes([data[*pos], data[*pos + 1]]);
    *pos += 2;
    Ok(v)
}

fn read_u32_be(data: &[u8], pos: &mut usize) -> Result<u32, WireError> {
    if *pos + 4 > data.len() {
        return Err(WireError::UnexpectedEof);
    }
    let v = u32::from_be_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]]);
    *pos += 4;
    Ok(v)
}

fn read_u64_be(data: &[u8], pos: &mut usize) -> Result<u64, WireError> {
    if *pos + 8 > data.len() {
        return Err(WireError::UnexpectedEof);
    }
    let v = u64::from_be_bytes([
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
    Ok(v)
}

fn read_u8(data: &[u8], pos: &mut usize) -> Result<u8, WireError> {
    if *pos + 1 > data.len() {
        return Err(WireError::UnexpectedEof);
    }
    let v = data[*pos];
    *pos += 1;
    Ok(v)
}

fn read_cstr(data: &[u8], pos: &mut usize) -> Result<String, WireError> {
    let start = *pos;
    while *pos < data.len() && data[*pos] != 0 {
        *pos += 1;
    }
    if *pos >= data.len() {
        return Err(WireError::InvalidPayload(
            "unterminated null-delimited string".to_string(),
        ));
    }
    let s = String::from_utf8_lossy(&data[start..*pos]).into_owned();
    *pos += 1; // consume '\0'
    Ok(s)
}

impl OmniPayload {
    pub fn freeze_tokens_for_address(
        property_id: u32,
        amount: u64,
        address: &str,
    ) -> Result<Self, WireError> {
        let addr = Address::parse(address)?;
        Ok(OmniPayload::FreezeTokens {
            property_id,
            amount,
            address_bytes: addr.to_omni_address_bytes(),
        })
    }

    pub fn unfreeze_tokens_for_address(
        property_id: u32,
        amount: u64,
        address: &str,
    ) -> Result<Self, WireError> {
        let addr = Address::parse(address)?;
        Ok(OmniPayload::UnfreezeTokens {
            property_id,
            amount,
            address_bytes: addr.to_omni_address_bytes(),
        })
    }

    /// Encode this payload to raw Omni payload bytes (without the 4-byte `"omni"` Class C marker).
    pub fn encode(&self) -> Vec<u8> {
        let mut p = Vec::new();
        match self {
            OmniPayload::SimpleSend {
                property_id,
                amount,
            } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::SIMPLE_SEND.to_be_bytes());
                p.extend_from_slice(&property_id.to_be_bytes());
                p.extend_from_slice(&amount.to_be_bytes());
            }
            OmniPayload::SendToOwners {
                property_id,
                amount,
                distribution_property,
            } => {
                let v0 = property_id == distribution_property;
                let ver: u16 = if v0 { 0 } else { 1 };
                p.extend_from_slice(&ver.to_be_bytes());
                p.extend_from_slice(&tx_type::SEND_TO_OWNERS.to_be_bytes());
                p.extend_from_slice(&property_id.to_be_bytes());
                p.extend_from_slice(&amount.to_be_bytes());
                if !v0 {
                    p.extend_from_slice(&distribution_property.to_be_bytes());
                }
            }
            OmniPayload::SendAll { ecosystem } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::SEND_ALL.to_be_bytes());
                p.push(*ecosystem);
            }
            OmniPayload::SendNonFungible {
                property_id,
                token_start,
                token_end,
            } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::SEND_NONFUNGIBLE.to_be_bytes());
                p.extend_from_slice(&property_id.to_be_bytes());
                p.extend_from_slice(&token_start.to_be_bytes());
                p.extend_from_slice(&token_end.to_be_bytes());
            }
            OmniPayload::SendToMany {
                property_id,
                outputs,
            } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::SEND_TO_MANY.to_be_bytes());
                p.extend_from_slice(&property_id.to_be_bytes());
                let count = outputs.len().min(255);
                p.push(count as u8);
                for &(vout, amt) in &outputs[..count] {
                    p.push(vout);
                    p.extend_from_slice(&amt.to_be_bytes());
                }
            }
            OmniPayload::DexSell {
                property_id,
                amount_for_sale,
                amount_desired,
                time_limit,
                min_fee,
                sub_action,
            } => {
                p.extend_from_slice(&1u16.to_be_bytes());
                p.extend_from_slice(&tx_type::DEX_SELL.to_be_bytes());
                p.extend_from_slice(&property_id.to_be_bytes());
                p.extend_from_slice(&amount_for_sale.to_be_bytes());
                p.extend_from_slice(&amount_desired.to_be_bytes());
                p.push(*time_limit);
                p.extend_from_slice(&min_fee.to_be_bytes());
                p.push(*sub_action);
            }
            OmniPayload::DexAccept {
                property_id,
                amount,
            } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::DEX_ACCEPT.to_be_bytes());
                p.extend_from_slice(&property_id.to_be_bytes());
                p.extend_from_slice(&amount.to_be_bytes());
            }
            OmniPayload::MetaDexTrade {
                property_for_sale,
                amount_for_sale,
                property_desired,
                amount_desired,
            } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::METADEX_TRADE.to_be_bytes());
                p.extend_from_slice(&property_for_sale.to_be_bytes());
                p.extend_from_slice(&amount_for_sale.to_be_bytes());
                p.extend_from_slice(&property_desired.to_be_bytes());
                p.extend_from_slice(&amount_desired.to_be_bytes());
            }
            OmniPayload::MetaDexCancelPrice {
                property_for_sale,
                amount_for_sale,
                property_desired,
                amount_desired,
            } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::METADEX_CANCEL_PRICE.to_be_bytes());
                p.extend_from_slice(&property_for_sale.to_be_bytes());
                p.extend_from_slice(&amount_for_sale.to_be_bytes());
                p.extend_from_slice(&property_desired.to_be_bytes());
                p.extend_from_slice(&amount_desired.to_be_bytes());
            }
            OmniPayload::MetaDexCancelPair {
                property_for_sale,
                property_desired,
            } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::METADEX_CANCEL_PAIR.to_be_bytes());
                p.extend_from_slice(&property_for_sale.to_be_bytes());
                p.extend_from_slice(&property_desired.to_be_bytes());
            }
            OmniPayload::MetaDexCancelEcosystem { ecosystem } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::METADEX_CANCEL_ECOSYSTEM.to_be_bytes());
                p.push(*ecosystem);
            }
            OmniPayload::IssuanceFixed {
                ecosystem,
                property_type,
                previous_property_id,
                category,
                subcategory,
                name,
                url,
                data,
                amount,
            } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::ISSUANCE_FIXED.to_be_bytes());
                p.push(*ecosystem);
                p.extend_from_slice(&property_type.to_be_bytes());
                p.extend_from_slice(&previous_property_id.to_be_bytes());
                push_cstr_truncated(&mut p, category);
                push_cstr_truncated(&mut p, subcategory);
                push_cstr_truncated(&mut p, name);
                push_cstr_truncated(&mut p, url);
                push_cstr_truncated(&mut p, data);
                p.extend_from_slice(&amount.to_be_bytes());
            }
            OmniPayload::IssuanceVariable {
                ecosystem,
                property_type,
                previous_property_id,
                category,
                subcategory,
                name,
                url,
                data,
                property_id_desired,
                amount_per_unit,
                deadline,
                early_bonus,
                issuer_percentage,
            } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::ISSUANCE_VARIABLE.to_be_bytes());
                p.push(*ecosystem);
                p.extend_from_slice(&property_type.to_be_bytes());
                p.extend_from_slice(&previous_property_id.to_be_bytes());
                push_cstr_truncated(&mut p, category);
                push_cstr_truncated(&mut p, subcategory);
                push_cstr_truncated(&mut p, name);
                push_cstr_truncated(&mut p, url);
                push_cstr_truncated(&mut p, data);
                p.extend_from_slice(&property_id_desired.to_be_bytes());
                p.extend_from_slice(&amount_per_unit.to_be_bytes());
                p.extend_from_slice(&deadline.to_be_bytes());
                p.push(*early_bonus);
                p.push(*issuer_percentage);
            }
            OmniPayload::CloseCrowdsale { property_id } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::CLOSE_CROWDSALE.to_be_bytes());
                p.extend_from_slice(&property_id.to_be_bytes());
            }
            OmniPayload::IssuanceManaged {
                ecosystem,
                property_type,
                previous_property_id,
                category,
                subcategory,
                name,
                url,
                data,
            } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::ISSUANCE_MANAGED.to_be_bytes());
                p.push(*ecosystem);
                p.extend_from_slice(&property_type.to_be_bytes());
                p.extend_from_slice(&previous_property_id.to_be_bytes());
                push_cstr_truncated(&mut p, category);
                push_cstr_truncated(&mut p, subcategory);
                push_cstr_truncated(&mut p, name);
                push_cstr_truncated(&mut p, url);
                push_cstr_truncated(&mut p, data);
            }
            OmniPayload::Grant {
                property_id,
                amount,
                info,
            } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::GRANT.to_be_bytes());
                p.extend_from_slice(&property_id.to_be_bytes());
                p.extend_from_slice(&amount.to_be_bytes());
                push_cstr_truncated(&mut p, info);
            }
            OmniPayload::Revoke {
                property_id,
                amount,
                memo,
            } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::REVOKE.to_be_bytes());
                p.extend_from_slice(&property_id.to_be_bytes());
                p.extend_from_slice(&amount.to_be_bytes());
                push_cstr_truncated(&mut p, memo);
            }
            OmniPayload::ChangeIssuer { property_id } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::CHANGE_ISSUER.to_be_bytes());
                p.extend_from_slice(&property_id.to_be_bytes());
            }
            OmniPayload::EnableFreezing { property_id } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::ENABLE_FREEZING.to_be_bytes());
                p.extend_from_slice(&property_id.to_be_bytes());
            }
            OmniPayload::DisableFreezing { property_id } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::DISABLE_FREEZING.to_be_bytes());
                p.extend_from_slice(&property_id.to_be_bytes());
            }
            OmniPayload::AddDelegate { property_id } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::ADD_DELEGATE.to_be_bytes());
                p.extend_from_slice(&property_id.to_be_bytes());
            }
            OmniPayload::RemoveDelegate { property_id } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::REMOVE_DELEGATE.to_be_bytes());
                p.extend_from_slice(&property_id.to_be_bytes());
            }
            OmniPayload::FreezeTokens {
                property_id,
                amount,
                address_bytes,
            } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::FREEZE_TOKENS.to_be_bytes());
                p.extend_from_slice(&property_id.to_be_bytes());
                p.extend_from_slice(&amount.to_be_bytes());
                p.extend_from_slice(address_bytes);
            }
            OmniPayload::UnfreezeTokens {
                property_id,
                amount,
                address_bytes,
            } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::UNFREEZE_TOKENS.to_be_bytes());
                p.extend_from_slice(&property_id.to_be_bytes());
                p.extend_from_slice(&amount.to_be_bytes());
                p.extend_from_slice(address_bytes);
            }
            OmniPayload::AnyData { data } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::ANYDATA.to_be_bytes());
                p.extend_from_slice(data);
            }
            OmniPayload::SetNonFungibleData {
                property_id,
                token_start,
                token_end,
                issuer,
                data,
            } => {
                p.extend_from_slice(&0u16.to_be_bytes());
                p.extend_from_slice(&tx_type::SET_NONFUNGIBLE_DATA.to_be_bytes());
                p.extend_from_slice(&property_id.to_be_bytes());
                p.extend_from_slice(&token_start.to_be_bytes());
                p.extend_from_slice(&token_end.to_be_bytes());
                p.push(*issuer);
                push_cstr_truncated(&mut p, data);
            }
            OmniPayload::DeactivateFeature { feature_id } => {
                p.extend_from_slice(&65535u16.to_be_bytes());
                p.extend_from_slice(&tx_type::DEACTIVATE_FEATURE.to_be_bytes());
                p.extend_from_slice(&feature_id.to_be_bytes());
            }
            OmniPayload::ActivateFeature {
                feature_id,
                activation_block,
                min_client_version,
            } => {
                p.extend_from_slice(&65535u16.to_be_bytes());
                p.extend_from_slice(&tx_type::ACTIVATE_FEATURE.to_be_bytes());
                p.extend_from_slice(&feature_id.to_be_bytes());
                p.extend_from_slice(&activation_block.to_be_bytes());
                p.extend_from_slice(&min_client_version.to_be_bytes());
            }
            OmniPayload::OmniCoreAlert {
                alert_type,
                expiry_value,
                message,
            } => {
                p.extend_from_slice(&65535u16.to_be_bytes());
                p.extend_from_slice(&tx_type::OMNICORE_ALERT.to_be_bytes());
                p.extend_from_slice(&alert_type.to_be_bytes());
                p.extend_from_slice(&expiry_value.to_be_bytes());
                p.extend_from_slice(message.as_bytes());
                p.push(0x00);
            }
            OmniPayload::Unknown {
                version,
                tx_type,
                body,
            } => {
                p.extend_from_slice(&version.to_be_bytes());
                p.extend_from_slice(&tx_type.to_be_bytes());
                p.extend_from_slice(body);
            }
        }
        p
    }

    /// Decode a raw Omni payload (without the 4-byte `"omni"` marker).
    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        let mut pos = 0;
        let version = read_u16_be(data, &mut pos)?;
        let kind = read_u16_be(data, &mut pos)?;
        match (version, kind) {
            (0, tx_type::SIMPLE_SEND) => Ok(OmniPayload::SimpleSend {
                property_id: read_u32_be(data, &mut pos)?,
                amount: read_u64_be(data, &mut pos)?,
            }),
            (0, tx_type::SEND_TO_OWNERS) => {
                let property_id = read_u32_be(data, &mut pos)?;
                let amount = read_u64_be(data, &mut pos)?;
                Ok(OmniPayload::SendToOwners {
                    property_id,
                    amount,
                    distribution_property: property_id,
                })
            }
            (1, tx_type::SEND_TO_OWNERS) => Ok(OmniPayload::SendToOwners {
                property_id: read_u32_be(data, &mut pos)?,
                amount: read_u64_be(data, &mut pos)?,
                distribution_property: read_u32_be(data, &mut pos)?,
            }),
            (0, tx_type::SEND_ALL) => Ok(OmniPayload::SendAll {
                ecosystem: read_u8(data, &mut pos)?,
            }),
            (0, tx_type::SEND_NONFUNGIBLE) => Ok(OmniPayload::SendNonFungible {
                property_id: read_u32_be(data, &mut pos)?,
                token_start: read_u64_be(data, &mut pos)?,
                token_end: read_u64_be(data, &mut pos)?,
            }),
            (0, tx_type::SEND_TO_MANY) => {
                let property_id = read_u32_be(data, &mut pos)?;
                let count = read_u8(data, &mut pos)? as usize;
                let mut outputs = Vec::with_capacity(count);
                for _ in 0..count {
                    let vout = read_u8(data, &mut pos)?;
                    let amt = read_u64_be(data, &mut pos)?;
                    outputs.push((vout, amt));
                }
                Ok(OmniPayload::SendToMany {
                    property_id,
                    outputs,
                })
            }
            (1, tx_type::DEX_SELL) => Ok(OmniPayload::DexSell {
                property_id: read_u32_be(data, &mut pos)?,
                amount_for_sale: read_u64_be(data, &mut pos)?,
                amount_desired: read_u64_be(data, &mut pos)?,
                time_limit: read_u8(data, &mut pos)?,
                min_fee: read_u64_be(data, &mut pos)?,
                sub_action: read_u8(data, &mut pos)?,
            }),
            (0, tx_type::DEX_ACCEPT) => Ok(OmniPayload::DexAccept {
                property_id: read_u32_be(data, &mut pos)?,
                amount: read_u64_be(data, &mut pos)?,
            }),
            (0, tx_type::METADEX_TRADE) => Ok(OmniPayload::MetaDexTrade {
                property_for_sale: read_u32_be(data, &mut pos)?,
                amount_for_sale: read_u64_be(data, &mut pos)?,
                property_desired: read_u32_be(data, &mut pos)?,
                amount_desired: read_u64_be(data, &mut pos)?,
            }),
            (0, tx_type::METADEX_CANCEL_PRICE) => Ok(OmniPayload::MetaDexCancelPrice {
                property_for_sale: read_u32_be(data, &mut pos)?,
                amount_for_sale: read_u64_be(data, &mut pos)?,
                property_desired: read_u32_be(data, &mut pos)?,
                amount_desired: read_u64_be(data, &mut pos)?,
            }),
            (0, tx_type::METADEX_CANCEL_PAIR) => Ok(OmniPayload::MetaDexCancelPair {
                property_for_sale: read_u32_be(data, &mut pos)?,
                property_desired: read_u32_be(data, &mut pos)?,
            }),
            (0, tx_type::METADEX_CANCEL_ECOSYSTEM) => Ok(OmniPayload::MetaDexCancelEcosystem {
                ecosystem: read_u8(data, &mut pos)?,
            }),
            (0, tx_type::ISSUANCE_FIXED) => Ok(OmniPayload::IssuanceFixed {
                ecosystem: read_u8(data, &mut pos)?,
                property_type: read_u16_be(data, &mut pos)?,
                previous_property_id: read_u32_be(data, &mut pos)?,
                category: read_cstr(data, &mut pos)?,
                subcategory: read_cstr(data, &mut pos)?,
                name: read_cstr(data, &mut pos)?,
                url: read_cstr(data, &mut pos)?,
                data: read_cstr(data, &mut pos)?,
                amount: read_u64_be(data, &mut pos)?,
            }),
            (0, tx_type::ISSUANCE_VARIABLE) => Ok(OmniPayload::IssuanceVariable {
                ecosystem: read_u8(data, &mut pos)?,
                property_type: read_u16_be(data, &mut pos)?,
                previous_property_id: read_u32_be(data, &mut pos)?,
                category: read_cstr(data, &mut pos)?,
                subcategory: read_cstr(data, &mut pos)?,
                name: read_cstr(data, &mut pos)?,
                url: read_cstr(data, &mut pos)?,
                data: read_cstr(data, &mut pos)?,
                property_id_desired: read_u32_be(data, &mut pos)?,
                amount_per_unit: read_u64_be(data, &mut pos)?,
                deadline: read_u64_be(data, &mut pos)?,
                early_bonus: read_u8(data, &mut pos)?,
                issuer_percentage: read_u8(data, &mut pos)?,
            }),
            (0, tx_type::CLOSE_CROWDSALE) => Ok(OmniPayload::CloseCrowdsale {
                property_id: read_u32_be(data, &mut pos)?,
            }),
            (0, tx_type::ISSUANCE_MANAGED) => Ok(OmniPayload::IssuanceManaged {
                ecosystem: read_u8(data, &mut pos)?,
                property_type: read_u16_be(data, &mut pos)?,
                previous_property_id: read_u32_be(data, &mut pos)?,
                category: read_cstr(data, &mut pos)?,
                subcategory: read_cstr(data, &mut pos)?,
                name: read_cstr(data, &mut pos)?,
                url: read_cstr(data, &mut pos)?,
                data: read_cstr(data, &mut pos)?,
            }),
            (0, tx_type::GRANT) => Ok(OmniPayload::Grant {
                property_id: read_u32_be(data, &mut pos)?,
                amount: read_u64_be(data, &mut pos)?,
                info: read_cstr(data, &mut pos)?,
            }),
            (0, tx_type::REVOKE) => Ok(OmniPayload::Revoke {
                property_id: read_u32_be(data, &mut pos)?,
                amount: read_u64_be(data, &mut pos)?,
                memo: read_cstr(data, &mut pos)?,
            }),
            (0, tx_type::CHANGE_ISSUER) => Ok(OmniPayload::ChangeIssuer {
                property_id: read_u32_be(data, &mut pos)?,
            }),
            (0, tx_type::ENABLE_FREEZING) => Ok(OmniPayload::EnableFreezing {
                property_id: read_u32_be(data, &mut pos)?,
            }),
            (0, tx_type::DISABLE_FREEZING) => Ok(OmniPayload::DisableFreezing {
                property_id: read_u32_be(data, &mut pos)?,
            }),
            (0, tx_type::ADD_DELEGATE) => Ok(OmniPayload::AddDelegate {
                property_id: read_u32_be(data, &mut pos)?,
            }),
            (0, tx_type::REMOVE_DELEGATE) => Ok(OmniPayload::RemoveDelegate {
                property_id: read_u32_be(data, &mut pos)?,
            }),
            (0, tx_type::FREEZE_TOKENS) => {
                let property_id = read_u32_be(data, &mut pos)?;
                let amount = read_u64_be(data, &mut pos)?;
                if pos + 21 > data.len() {
                    return Err(WireError::UnexpectedEof);
                }
                let mut address_bytes = [0u8; 21];
                address_bytes.copy_from_slice(&data[pos..pos + 21]);
                Ok(OmniPayload::FreezeTokens {
                    property_id,
                    amount,
                    address_bytes,
                })
            }
            (0, tx_type::UNFREEZE_TOKENS) => {
                let property_id = read_u32_be(data, &mut pos)?;
                let amount = read_u64_be(data, &mut pos)?;
                if pos + 21 > data.len() {
                    return Err(WireError::UnexpectedEof);
                }
                let mut address_bytes = [0u8; 21];
                address_bytes.copy_from_slice(&data[pos..pos + 21]);
                Ok(OmniPayload::UnfreezeTokens {
                    property_id,
                    amount,
                    address_bytes,
                })
            }
            (0, tx_type::ANYDATA) => Ok(OmniPayload::AnyData {
                data: data[pos..].to_vec(),
            }),
            (0, tx_type::SET_NONFUNGIBLE_DATA) => Ok(OmniPayload::SetNonFungibleData {
                property_id: read_u32_be(data, &mut pos)?,
                token_start: read_u64_be(data, &mut pos)?,
                token_end: read_u64_be(data, &mut pos)?,
                issuer: read_u8(data, &mut pos)?,
                data: read_cstr(data, &mut pos)?,
            }),
            (65535, tx_type::DEACTIVATE_FEATURE) => Ok(OmniPayload::DeactivateFeature {
                feature_id: read_u16_be(data, &mut pos)?,
            }),
            (65535, tx_type::ACTIVATE_FEATURE) => Ok(OmniPayload::ActivateFeature {
                feature_id: read_u16_be(data, &mut pos)?,
                activation_block: read_u32_be(data, &mut pos)?,
                min_client_version: read_u32_be(data, &mut pos)?,
            }),
            (65535, tx_type::OMNICORE_ALERT) => Ok(OmniPayload::OmniCoreAlert {
                alert_type: read_u16_be(data, &mut pos)?,
                expiry_value: read_u32_be(data, &mut pos)?,
                message: read_cstr(data, &mut pos)?,
            }),
            _ => Ok(OmniPayload::Unknown {
                version,
                tx_type: kind,
                body: data[pos..].to_vec(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn test_cpp_create_payload_golden_vectors() {
        // Every golden vector from src/omnicore/test/create_payload_tests.cpp + OMNILAB-EVAL.md wiki vector.
        let vectors: Vec<(OmniPayload, &str)> = vec![
            // Wiki vector (OMNILAB-EVAL.md §2(b)): property 2, amount 0.1 = 10_000_000
            (
                OmniPayload::SimpleSend {
                    property_id: 2,
                    amount: 10_000_000,
                },
                "00000000000000020000000000989680",
            ),
            // payload_simple_send
            (
                OmniPayload::SimpleSend {
                    property_id: 1,
                    amount: 100_000_000,
                },
                "00000000000000010000000005f5e100",
            ),
            // payload_send_to_owners (v0)
            (
                OmniPayload::SendToOwners {
                    property_id: 1,
                    amount: 100_000_000,
                    distribution_property: 1,
                },
                "00000003000000010000000005f5e100",
            ),
            // payload_send_to_owners_v1
            (
                OmniPayload::SendToOwners {
                    property_id: 1,
                    amount: 100_000_000,
                    distribution_property: 3,
                },
                "00010003000000010000000005f5e10000000003",
            ),
            // payload_send_all
            (OmniPayload::SendAll { ecosystem: 2 }, "0000000402"),
            // payload_send_to_many_1
            (
                OmniPayload::SendToMany {
                    property_id: 1,
                    outputs: vec![(1, 100_000_000)],
                },
                "000000070000000101010000000005f5e100",
            ),
            // payload_send_to_many_2
            (
                OmniPayload::SendToMany {
                    property_id: 31,
                    outputs: vec![(1, 2_000_000_000), (2, 1_500_000_000), (4, 3_000_000_000)],
                },
                "000000070000001f03010000000077359400020000000059682f000400000000b2d05e00",
            ),
            // payload_dex_offer
            (
                OmniPayload::DexSell {
                    property_id: 1,
                    amount_for_sale: 100_000_000,
                    amount_desired: 20_000_000,
                    time_limit: 10,
                    min_fee: 10_000,
                    sub_action: 1,
                },
                "00010014000000010000000005f5e1000000000001312d000a000000000000271001",
            ),
            // payload_accept_dex_offer
            (
                OmniPayload::DexAccept {
                    property_id: 1,
                    amount: 130_000_000,
                },
                "00000016000000010000000007bfa480",
            ),
            // payload_meta_dex_new_trade
            (
                OmniPayload::MetaDexTrade {
                    property_for_sale: 1,
                    amount_for_sale: 250_000_000,
                    property_desired: 31,
                    amount_desired: 5_000_000_000,
                },
                "0000001900000001000000000ee6b2800000001f000000012a05f200",
            ),
            // payload_meta_dex_cancel_at_price
            (
                OmniPayload::MetaDexCancelPrice {
                    property_for_sale: 1,
                    amount_for_sale: 250_000_000,
                    property_desired: 31,
                    amount_desired: 5_000_000_000,
                },
                "0000001a00000001000000000ee6b2800000001f000000012a05f200",
            ),
            // payload_meta_dex_cancel_pair
            (
                OmniPayload::MetaDexCancelPair {
                    property_for_sale: 1,
                    property_desired: 31,
                },
                "0000001b000000010000001f",
            ),
            // payload_meta_dex_cancel_ecosystem
            (
                OmniPayload::MetaDexCancelEcosystem { ecosystem: 1 },
                "0000001c01",
            ),
            // payload_create_property (type 50)
            (
                OmniPayload::IssuanceFixed {
                    ecosystem: 1,
                    property_type: 1,
                    previous_property_id: 0,
                    category: "Companies".into(),
                    subcategory: "Bitcoin Mining".into(),
                    name: "Quantum Miner".into(),
                    url: "builder.bitwatch.co".into(),
                    data: "".into(),
                    amount: 1_000_000,
                },
                "0000003201000100000000436f6d70616e69657300426974636f696e204d696e696e67\
                 005175616e74756d204d696e6572006275696c6465722e62697477617463682e636f00\
                 0000000000000f4240",
            ),
            // payload_create_crowdsale (type 51)
            (
                OmniPayload::IssuanceVariable {
                    ecosystem: 1,
                    property_type: 1,
                    previous_property_id: 0,
                    category: "Companies".into(),
                    subcategory: "Bitcoin Mining".into(),
                    name: "Quantum Miner".into(),
                    url: "builder.bitwatch.co".into(),
                    data: "".into(),
                    property_id_desired: 1,
                    amount_per_unit: 100,
                    deadline: 7_731_414_000,
                    early_bonus: 10,
                    issuer_percentage: 12,
                },
                "0000003301000100000000436f6d70616e69657300426974636f696e204d696e696e67\
                 005175616e74756d204d696e6572006275696c6465722e62697477617463682e636f00\
                 0000000001000000000000006400000001ccd403f00a0c",
            ),
            // payload_close_crowdsale (type 53)
            (
                OmniPayload::CloseCrowdsale { property_id: 9 },
                "0000003500000009",
            ),
            // payload_create_managed_property (type 54)
            (
                OmniPayload::IssuanceManaged {
                    ecosystem: 1,
                    property_type: 1,
                    previous_property_id: 0,
                    category: "Companies".into(),
                    subcategory: "Bitcoin Mining".into(),
                    name: "Quantum Miner".into(),
                    url: "builder.bitwatch.co".into(),
                    data: "".into(),
                },
                "0000003601000100000000436f6d70616e69657300426974636f696e204d696e696e67\
                 005175616e74756d204d696e6572006275696c6465722e62697477617463682e636f00\
                 00",
            ),
            // payload_grant_tokens (type 55)
            (
                OmniPayload::Grant {
                    property_id: 8,
                    amount: 1000,
                    info: "First Milestone Reached!".into(),
                },
                "000000370000000800000000000003e84669727374204d696c6573746f6e6520526561636865642100",
            ),
            // payload_revoke_tokens (type 56)
            (
                OmniPayload::Revoke {
                    property_id: 8,
                    amount: 1000,
                    memo: "Redemption of tokens for Bob, Thanks Bob!".into(),
                },
                "000000380000000800000000000003e8526564656d7074696f6e206f6620746f6b656e\
                 7320666f7220426f622c205468616e6b7320426f622100",
            ),
            // payload_change_property_manager (type 70)
            (
                OmniPayload::ChangeIssuer { property_id: 13 },
                "000000460000000d",
            ),
            // payload_enable_freezing (type 71)
            (
                OmniPayload::EnableFreezing { property_id: 4 },
                "0000004700000004",
            ),
            // payload_disable_freezing (type 72)
            (
                OmniPayload::DisableFreezing { property_id: 4 },
                "0000004800000004",
            ),
            // payload_add_delegate (type 73)
            (
                OmniPayload::AddDelegate { property_id: 21 },
                "0000004900000015",
            ),
            // payload_remove_delegate (type 74)
            (
                OmniPayload::RemoveDelegate { property_id: 21 },
                "0000004a00000015",
            ),
            // payload_freeze_tokens (type 185)
            (
                OmniPayload::freeze_tokens_for_address(
                    4,
                    1000,
                    "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
                )
                .unwrap(),
                "000000b90000000400000000000003e800946cb2e08075bcbaf157e47bcb67eb2b2339d242",
            ),
            // payload_unfreeze_tokens (type 186)
            (
                OmniPayload::unfreeze_tokens_for_address(
                    4,
                    1000,
                    "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
                )
                .unwrap(),
                "000000ba0000000400000000000003e800946cb2e08075bcbaf157e47bcb67eb2b2339d242",
            ),
            // payload_anydata (type 200)
            (
                OmniPayload::AnyData {
                    data: hex::decode("646578782032303230").unwrap(),
                },
                "000000c8646578782032303230",
            ),
            // payload_feature_deactivation (type 65533)
            (
                OmniPayload::DeactivateFeature { feature_id: 1 },
                "fffffffd0001",
            ),
            // payload_feature_activation (type 65534)
            (
                OmniPayload::ActivateFeature {
                    feature_id: 1,
                    activation_block: 370_000,
                    min_client_version: 999,
                },
                "fffffffe00010005a550000003e7",
            ),
            // payload_omnicore_alert_block (type 65535)
            (
                OmniPayload::OmniCoreAlert {
                    alert_type: 1,
                    expiry_value: 300_000,
                    message: "test".into(),
                },
                "ffffffff0001000493e07465737400",
            ),
        ];

        for (payload, expected_hex) in vectors {
            let encoded = payload.encode();
            assert_eq!(hex::encode(&encoded), expected_hex);
            let decoded = OmniPayload::decode(&encoded).unwrap();
            assert_eq!(decoded, payload);
        }
    }

    #[test]
    fn test_string_truncation_matches_cpp() {
        let long = "x".repeat(700);
        let p = OmniPayload::IssuanceFixed {
            ecosystem: 1,
            property_type: 1,
            previous_property_id: 0,
            category: long.clone(),
            subcategory: long.clone(),
            name: long.clone(),
            url: long.clone(),
            data: long.clone(),
            amount: 1_000_000,
        };
        assert_eq!(p.encode().len(), 1299);

        let g = OmniPayload::Grant {
            property_id: 8,
            amount: 1000,
            info: long,
        };
        assert_eq!(g.encode().len(), 272);
    }
}
