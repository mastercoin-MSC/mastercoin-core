//! Zero-dependency HTTP/1.1 JSON-RPC 2.0 client for `bitcoind` / `omnicored`
//! with optional RFC 1928 SOCKS5 proxy support (e.g. Tor `127.0.0.1:9050`).

use std::fmt;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::swap_leg::SwapError;

/// Maximum accepted `bitcoind` HTTP response size. Mirrors the shielded
/// wallet HTTP client's bound so a hostile or compromised endpoint cannot
/// exhaust memory with an unbounded response body.
pub const MAX_RPC_RESPONSE_BYTES: u64 = 32 * 1024 * 1024;

/// Hard cap on raw-transaction fetches when scanning the **mempool**
/// (`getrawmempool` + `getrawtransaction`) in one funding-spend scan.
/// Confirmed blocks are scanned via `getblock <hash> 2` (1 RPC per
/// block, no per-tx cap) and are bounded independently by
/// [`MAX_SPEND_SCAN_BLOCKS`], so a full mempool never starves
/// confirmed block discovery.
pub const MAX_SPEND_SCAN_TX_FETCHES: usize = 512;

/// Maximum number of blocks scanned backwards from tip in one
/// funding-spend scan (two weeks of Bitcoin blocks). Bounds RPC
/// work when no journaled `btc_funding_height` is available (or on
/// very old swaps) without a per-tx cutoff that breaks realistic
/// 2,000–4,000-tx mainnet blocks.
pub const MAX_SPEND_SCAN_BLOCKS: u64 = 2016;

/// Connect with an explicit timeout: bare `TcpStream::connect` can block
/// for the OS SYN timeout (minutes) on a filtered host, long past the
/// caller's read/write timeout budget.
fn connect_with_timeout(target: &str, timeout: Duration) -> Result<TcpStream, SwapError> {
    let timeout = if timeout.is_zero() {
        Duration::from_millis(1)
    } else {
        timeout
    };
    let addrs: Vec<std::net::SocketAddr> = target
        .to_socket_addrs()
        .map_err(|e| SwapError::Rpc(format!("connect {target}: {e}")))?
        .collect();
    let mut last_err: Option<std::io::Error> = None;
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(SwapError::Rpc(format!(
        "connect {target}: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no address resolved".to_string())
    )))
}

/// Refuse CR/LF or control characters in values interpolated into HTTP
/// request lines/headers (header injection / request smuggling).
fn check_no_crlf(value: &str, what: &str) -> Result<(), SwapError> {
    if value.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(SwapError::Rpc(format!(
            "refusing {what} containing CRLF/control characters (HTTP header injection)"
        )));
    }
    Ok(())
}

/// Minimal RFC 4648 Base64 encoder for HTTP Basic Auth.
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Connect to `target` (`host:port`) directly or through an RFC 1928 SOCKS5 proxy
/// (such as a local Tor daemon at `127.0.0.1:9050` for `.onion` or privacy-preserving RPC).
/// Host part of a `host:port` target (handles bracketed IPv6 loosely by
/// falling back to the whole string before the last colon).
pub fn target_host(target: &str) -> &str {
    match target.rsplit_once(':') {
        Some((host, _)) => host,
        None => target,
    }
}

/// True when the target host is a Tor `.onion` name.
pub fn is_onion_target(target: &str) -> bool {
    target_host(target).to_ascii_lowercase().ends_with(".onion")
}

/// Connect directly or through a SOCKS5 proxy, with optional RFC 1929
/// username/password authentication carrying a per-session isolation token.
///
/// When `isolation_token` is `Some`, the greeting offers both NO-AUTH (0x00)
/// and USERNAME/PASSWORD (0x02); if the proxy selects 0x02, the token is sent
/// as the RFC 1929 password (username `mastercoin`), so Tor's
/// `IsolateSOCKSAuth` places this connection on a circuit distinct from any
/// other token. A `.onion` target with no proxy configured is refused
/// fail-closed: resolving it directly would leak the name to clearnet DNS.
pub fn connect_tcp_or_socks5_isolated(
    target: &str,
    socks5_proxy: Option<&str>,
    timeout_ms: u64,
    isolation_token: Option<&str>,
) -> Result<TcpStream, SwapError> {
    let timeout = Duration::from_millis(timeout_ms);
    let Some(proxy_addr) = socks5_proxy else {
        if is_onion_target(target) {
            return Err(SwapError::Rpc(format!(
                "refusing .onion target '{target}' without a SOCKS5 proxy (clearnet DNS leak)"
            )));
        }
        let stream = connect_with_timeout(target, timeout)?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        return Ok(stream);
    };

    let (host, port_str) = target
        .rsplit_once(':')
        .ok_or_else(|| SwapError::Rpc(format!("invalid host:port target '{target}'")))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| SwapError::Rpc(format!("invalid port in '{target}'")))?;

    let mut stream = connect_with_timeout(proxy_addr, timeout)?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    // Greeting: VER=5, methods offered depend on whether an isolation token
    // is present: [0x00] alone, or [0x00, 0x02] (RFC 1929) with a token.
    let greeting: &[u8] = if isolation_token.is_some() {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream
        .write_all(greeting)
        .map_err(|e| SwapError::Rpc(format!("SOCKS5 greeting write: {e}")))?;
    let mut greet_resp = [0u8; 2];
    stream
        .read_exact(&mut greet_resp)
        .map_err(|e| SwapError::Rpc(format!("SOCKS5 greeting read: {e}")))?;
    if greet_resp[0] != 0x05 {
        return Err(SwapError::Rpc(format!(
            "SOCKS5 auth negotiation failed: {:?}",
            greet_resp
        )));
    }
    match greet_resp[1] {
        0x00 => {}
        0x02 => {
            let token = isolation_token.ok_or_else(|| {
                SwapError::Rpc("SOCKS5 proxy requires RFC 1929 auth but no isolation token was supplied".to_string())
            })?;
            let uname: &[u8] = b"mastercoin";
            let passwd = token.as_bytes();
            if uname.len() > 255 || passwd.len() > 255 || passwd.is_empty() {
                return Err(SwapError::Rpc("SOCKS5 RFC 1929 credential length invalid".to_string()));
            }
            let mut auth = vec![0x01, uname.len() as u8];
            auth.extend_from_slice(uname);
            auth.push(passwd.len() as u8);
            auth.extend_from_slice(passwd);
            stream
                .write_all(&auth)
                .map_err(|e| SwapError::Rpc(format!("SOCKS5 RFC1929 auth write: {e}")))?;
            let mut auth_resp = [0u8; 2];
            stream
                .read_exact(&mut auth_resp)
                .map_err(|e| SwapError::Rpc(format!("SOCKS5 RFC1929 auth read: {e}")))?;
            if auth_resp != [0x01, 0x00] {
                return Err(SwapError::Rpc(format!(
                    "SOCKS5 RFC 1929 authentication rejected: {:?}",
                    auth_resp
                )));
            }
        }
        other => {
            return Err(SwapError::Rpc(format!(
                "SOCKS5 proxy selected unsupported auth method 0x{other:02x}"
            )));
        }
    }

    // CONNECT request: VER=5, CMD=1 (CONNECT), RSV=0, ATYP, DST.ADDR, DST.PORT
    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        req.push(0x01); // IPv4
        req.extend_from_slice(&ip.octets());
    } else {
        let host_bytes = host.as_bytes();
        if host_bytes.len() > 255 {
            return Err(SwapError::Rpc("SOCKS5 hostname too long".to_string()));
        }
        req.push(0x03); // DOMAINNAME (required for Tor .onion)
        req.push(host_bytes.len() as u8);
        req.extend_from_slice(host_bytes);
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&req)
        .map_err(|e| SwapError::Rpc(format!("SOCKS5 connect write: {e}")))?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| SwapError::Rpc(format!("SOCKS5 connect read: {e}")))?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(SwapError::Rpc(format!(
            "SOCKS5 CONNECT rejected (rep=0x{:02x})",
            hdr[1]
        )));
    }
    // Consume BND.ADDR + BND.PORT
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream
                .read_exact(&mut skip)
                .map_err(|e| SwapError::Rpc(format!("SOCKS5 ipv4 tail read: {e}")))?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .map_err(|e| SwapError::Rpc(format!("SOCKS5 domain len read: {e}")))?;
            let mut skip = vec![0u8; (len[0] as usize) + 2];
            stream
                .read_exact(&mut skip)
                .map_err(|e| SwapError::Rpc(format!("SOCKS5 domain tail read: {e}")))?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream
                .read_exact(&mut skip)
                .map_err(|e| SwapError::Rpc(format!("SOCKS5 ipv6 tail read: {e}")))?;
        }
        other => {
            return Err(SwapError::Rpc(format!("SOCKS5 unknown atyp 0x{other:02x}")));
        }
    }
    Ok(stream)
}

/// Backwards-compatible wrapper: no isolation token (see
/// [`connect_tcp_or_socks5_isolated`]). `.onion` targets without a proxy are
/// refused fail-closed, exactly as in the isolated variant.
pub fn connect_tcp_or_socks5(
    target: &str,
    socks5_proxy: Option<&str>,
    timeout_ms: u64,
) -> Result<TcpStream, SwapError> {
    connect_tcp_or_socks5_isolated(target, socks5_proxy, timeout_ms, None)
}

/// Result of a SOCKS5 capability probe (used by the `privacy-check` CLI).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks5Probe {
    /// TCP connection to the proxy succeeded.
    pub reachable: bool,
    /// Proxy accepted the NO-AUTH method (0x00).
    pub no_auth_supported: bool,
    /// Proxy accepted the RFC 1929 USERNAME/PASSWORD method (0x02).
    pub rfc1929_supported: bool,
    /// Human-readable failure detail, if any stage failed.
    pub error: Option<String>,
}

/// Probe a SOCKS5 proxy for NO-AUTH and RFC 1929 support without connecting
/// onwards: sends two greetings on separate connections and records which
/// method each selects. Never sends credentials.
pub fn probe_socks5(proxy_addr: &str, timeout_ms: u64) -> Socks5Probe {
    fn probe_one(proxy_addr: &str, timeout: Duration, methods: &[u8]) -> Result<u8, String> {
        let mut stream = connect_with_timeout(proxy_addr, timeout)
            .map_err(|e| format!("connect SOCKS5 {proxy_addr}: {e}"))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let mut greet = vec![0x05, methods.len() as u8];
        greet.extend_from_slice(methods);
        stream
            .write_all(&greet)
            .map_err(|e| format!("SOCKS5 probe greeting write: {e}"))?;
        let mut resp = [0u8; 2];
        stream
            .read_exact(&mut resp)
            .map_err(|e| format!("SOCKS5 probe greeting read: {e}"))?;
        if resp[0] != 0x05 {
            return Err(format!("SOCKS5 probe: bad version in reply {resp:?}"));
        }
        Ok(resp[1])
    }
    let timeout = Duration::from_millis(timeout_ms);
    let mut probe = Socks5Probe {
        reachable: false,
        no_auth_supported: false,
        rfc1929_supported: false,
        error: None,
    };
    match probe_one(proxy_addr, timeout, &[0x00]) {
        Ok(method) => {
            probe.reachable = true;
            probe.no_auth_supported = method == 0x00;
        }
        Err(e) => {
            probe.error = Some(e);
            return probe;
        }
    }
    match probe_one(proxy_addr, timeout, &[0x02]) {
        Ok(method) => {
            probe.rfc1929_supported = method == 0x02;
        }
        Err(e) => {
            probe.error = Some(e);
        }
    }
    probe
}

/// Summary of an unspent output returned by `bitcoind` `gettxout`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinTxOutInfo {
    pub confirmations: u64,
    pub value_sats: u64,
    pub script_pubkey_hex: String,
}

/// Signed but unbroadcast SegWit Bitcoin funding transaction whose `(txid, vout)` is
/// non-malleable (BIP-141/BIP-341) and safe for pre-signing a dual-key CSV refund adaptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedBtcFundingTx {
    pub txid: String,
    pub vout: u32,
    pub amount_sats: u64,
    pub raw_tx_hex: String,
    pub start_height: u64,
}

/// Zero-dependency HTTP/1.1 JSON-RPC 2.0 client for `bitcoind` / `omnicored`.
#[derive(Clone)]
pub struct BitcoinRpcClient {
    /// Host and port, e.g. `"127.0.0.1:38332"` (Signet) or `"127.0.0.1:18443"` (Regtest).
    pub endpoint: String,
    pub basic_auth: Option<(String, String)>,
    pub socks5_proxy: Option<String>,
    /// Per-session Tor stream-isolation token (RFC 1929 password), if any.
    pub isolation_token: Option<String>,
    pub timeout_ms: u64,
}

impl fmt::Debug for BitcoinRpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BitcoinRpcClient")
            .field("endpoint", &self.endpoint)
            .field(
                "basic_auth",
                &self.basic_auth.as_ref().map(|_| "[redacted]"),
            )
            .field("socks5_proxy", &self.socks5_proxy)
            .field(
                "isolation_token",
                &self.isolation_token.as_ref().map(|_| "[redacted]"),
            )
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

impl Drop for BitcoinRpcClient {
    fn drop(&mut self) {
        // Zeroize credential material so it does not linger in freed memory.
        if let Some((user, pass)) = &mut self.basic_auth {
            crate::journal::zeroize_slice(unsafe { user.as_bytes_mut() });
            crate::journal::zeroize_slice(unsafe { pass.as_bytes_mut() });
        }
        if let Some(token) = &mut self.isolation_token {
            crate::journal::zeroize_slice(unsafe { token.as_bytes_mut() });
        }
    }
}

impl BitcoinRpcClient {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            basic_auth: None,
            socks5_proxy: None,
            isolation_token: None,
            timeout_ms: 10_000,
        }
    }

    pub fn with_basic_auth(mut self, user: impl Into<String>, pass: impl Into<String>) -> Self {
        self.basic_auth = Some((user.into(), pass.into()));
        self
    }

    pub fn with_socks5_proxy(mut self, proxy: impl Into<String>) -> Self {
        self.socks5_proxy = Some(proxy.into());
        self
    }

    /// Set the per-session Tor stream-isolation token (e.g. `swap:<id>:btc`).
    pub fn with_isolation_token(mut self, token: impl Into<String>) -> Self {
        self.isolation_token = Some(token.into());
        self
    }

    pub fn call_raw(&self, method: &str, params_json: &str) -> Result<String, SwapError> {
        check_no_crlf(&self.endpoint, "RPC endpoint")?;
        check_no_crlf(method, "RPC method")?;
        if method.is_empty()
            || !method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
        {
            return Err(SwapError::Rpc(
                "RPC method contains invalid characters".to_string(),
            ));
        }
        let body = format!(
            r#"{{"jsonrpc":"1.0","id":"mastercoin-swap","method":"{}","params":{}}}"#,
            method, params_json
        );
        let mut req = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.endpoint,
            body.len()
        );
        if let Some((u, p)) = &self.basic_auth {
            let creds = base64_encode(format!("{u}:{p}").as_bytes());
            req.push_str(&format!("Authorization: Basic {creds}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(&body);

        let mut stream = connect_tcp_or_socks5_isolated(
            &self.endpoint,
            self.socks5_proxy.as_deref(),
            self.timeout_ms,
            self.isolation_token.as_deref(),
        )?;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| SwapError::Rpc(format!("bitcoind write: {e}")))?;

        let mut resp = Vec::new();
        std::io::Read::by_ref(&mut stream)
            .take(MAX_RPC_RESPONSE_BYTES + 1)
            .read_to_end(&mut resp)
            .map_err(|e| SwapError::Rpc(format!("bitcoind read: {e}")))?;
        if (resp.len() as u64) > MAX_RPC_RESPONSE_BYTES {
            return Err(SwapError::Rpc(format!(
                "bitcoind response exceeded maximum size limit ({MAX_RPC_RESPONSE_BYTES} bytes)"
            )));
        }
        let resp_str = String::from_utf8(resp)
            .map_err(|e| SwapError::Rpc(format!("bitcoind non-utf8: {e}")))?;
        let (headers, resp_body) = resp_str
            .split_once("\r\n\r\n")
            .ok_or_else(|| SwapError::Rpc("malformed bitcoind HTTP response".to_string()))?;
        let status = headers.lines().next().unwrap_or("");
        if !status.contains(" 200 ") {
            return Err(SwapError::Rpc(format!("bitcoind HTTP error: {status}")));
        }
        if resp_body.contains(r#""error""#) && !resp_body.contains(r#""error":null"#) {
            return Err(SwapError::Rpc(format!("bitcoind RPC error: {resp_body}")));
        }
        Ok(resp_body.to_string())
    }

    pub fn get_block_count(&self) -> Result<u64, SwapError> {
        let resp = self.call_raw("getblockcount", "[]")?;
        extract_json_u64(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing result in getblockcount: {resp}")))
    }

    /// Query UTXO set (`gettxout <txid> <vout> true`). Returns `None` if spent or unknown.
    /// With `include_mempool=true` a mempool spend also reports `None`.
    pub fn get_tx_out(&self, txid: &str, vout: u32) -> Result<Option<BitcoinTxOutInfo>, SwapError> {
        self.get_tx_out_with_mempool(txid, vout, true)
    }

    /// Query the confirmed UTXO set only (`gettxout <txid> <vout> false`).
    /// `Ok(None)` proves the output is spent in a confirmed block (or
    /// unknown); a mempool-only spend still reports `Ok(Some(_))`.
    pub fn get_tx_out_confirmed(
        &self,
        txid: &str,
        vout: u32,
    ) -> Result<Option<BitcoinTxOutInfo>, SwapError> {
        self.get_tx_out_with_mempool(txid, vout, false)
    }

    fn get_tx_out_with_mempool(
        &self,
        txid: &str,
        vout: u32,
        include_mempool: bool,
    ) -> Result<Option<BitcoinTxOutInfo>, SwapError> {
        let params = format!(r#"["{}",{},{}]"#, json_escape(txid), vout, include_mempool);
        let resp = self.call_raw("gettxout", &params)?;
        if resp.contains(r#""result":null"#) {
            return Ok(None);
        }
        let confirmations = extract_json_u64(&resp, "confirmations").unwrap_or(0);
        let value_sats = extract_btc_as_sats(&resp, "value")
            .ok_or_else(|| SwapError::Rpc(format!("missing value in gettxout: {resp}")))?;
        let script_pubkey_hex = extract_json_string(&resp, "hex").unwrap_or_default();
        Ok(Some(BitcoinTxOutInfo {
            confirmations,
            value_sats,
            script_pubkey_hex,
        }))
    }

    /// Broadcast a signed raw transaction hex via `sendrawtransaction`, returning its txid.
    pub fn send_raw_transaction(&self, tx_hex: &str) -> Result<String, SwapError> {
        let params = format!(r#"["{}"]"#, json_escape(tx_hex));
        let resp = self.call_raw("sendrawtransaction", &params)?;
        extract_json_string(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing txid in sendrawtransaction: {resp}")))
    }

    /// Generate a fresh receiving address (`getnewaddress <label> <address_type>`).
    pub fn get_new_address(&self, label: &str, address_type: &str) -> Result<String, SwapError> {
        let params = format!(r#"["{}","{}"]"#, json_escape(label), json_escape(address_type));
        let resp = self.call_raw("getnewaddress", &params)?;
        extract_json_string(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing address in getnewaddress: {resp}")))
    }

    /// Resolve an address's exact `scriptPubKey` bytes via `getaddressinfo` (falling back to `validateaddress`).
    pub fn get_address_script_pubkey(&self, address: &str) -> Result<Vec<u8>, SwapError> {
        let params = format!(r#"["{}"]"#, json_escape(address));
        let resp = self
            .call_raw("getaddressinfo", &params)
            .or_else(|_| self.call_raw("validateaddress", &params))?;
        let spk_hex = extract_json_string(&resp, "scriptPubKey")
            .ok_or_else(|| SwapError::Rpc(format!("missing scriptPubKey in address info: {resp}")))?;
        mastercoin_wire::hex::decode(&spk_hex)
            .map_err(|e| SwapError::Rpc(format!("invalid scriptPubKey hex: {e}")))
    }

    /// Send exact satoshis to `address` via `sendtoaddress`, returning the broadcast txid.
    pub fn send_to_address(&self, address: &str, amount_sats: u64) -> Result<String, SwapError> {
        let btc_str = format_sats_as_btc(amount_sats);
        let params = format!(r#"["{}",{}]"#, json_escape(address), btc_str);
        let resp = self.call_raw("sendtoaddress", &params)?;
        extract_json_string(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing txid in sendtoaddress: {resp}")))
    }

    /// Create, fund (`lockUnspents: true`), and sign a SegWit funding transaction to `address`
    /// WITHOUT broadcasting it, so a dual-key Taproot refund pre-signature can be verified over
    /// its non-malleable `(txid, vout)` BEFORE any BTC leaves the Maker's hot wallet.
    pub fn create_and_sign_funding_tx(
        &self,
        address: &str,
        amount_sats: u64,
        expected_spk: &[u8],
    ) -> Result<PreparedBtcFundingTx, SwapError> {
        if amount_sats == 0 {
            return Err(SwapError::InvalidProof("amount_sats must be > 0".to_string()));
        }
        let start_height = self.get_block_count()?;
        let btc_str = format_sats_as_btc(amount_sats);
        let create_params = format!(r#"[[],{{"{}":{}}}]"#, json_escape(address), btc_str);
        let create_resp = self.call_raw("createrawtransaction", &create_params)?;
        let unsigned_hex = extract_json_string(&create_resp, "result").ok_or_else(|| {
            SwapError::Rpc(format!("missing hex in createrawtransaction: {create_resp}"))
        })?;

        let fund_params = format!(
            r#"["{}",{{"lockUnspents":true}}]"#,
            json_escape(&unsigned_hex)
        );
        let fund_resp = self.call_raw("fundrawtransaction", &fund_params)?;
        let funded_hex = extract_json_string(&fund_resp, "hex").ok_or_else(|| {
            SwapError::Rpc(format!("missing hex in fundrawtransaction: {fund_resp}"))
        })?;

        let sign_params = format!(r#"["{}"]"#, json_escape(&funded_hex));
        let sign_resp = self.call_raw("signrawtransactionwithwallet", &sign_params)?;
        if !(sign_resp.contains(r#""complete":true"#) || sign_resp.contains(r#""complete": true"#)) {
            return Err(SwapError::Rpc(format!(
                "signrawtransactionwithwallet did not complete signing: {sign_resp}"
            )));
        }
        let signed_hex = extract_json_string(&sign_resp, "hex").ok_or_else(|| {
            SwapError::Rpc(format!(
                "missing hex in signrawtransactionwithwallet: {sign_resp}"
            ))
        })?;

        let raw_bytes = mastercoin_wire::hex::decode(&signed_hex)
            .map_err(|e| SwapError::Rpc(format!("invalid signed funding tx hex: {e}")))?;
        let tx = mastercoin_wire::tx::Transaction::deserialize(&raw_bytes)
            .map_err(|e| SwapError::Rpc(format!("deserialize signed funding tx: {e}")))?;
        if tx.inputs.is_empty() || !tx.inputs.iter().all(|inp| !inp.witness.is_empty()) {
            return Err(SwapError::InvalidProof(
                "funding tx contains non-SegWit input; refusing malleable txid before refund_presig"
                    .to_string(),
            ));
        }

        let mut matched: Option<(u32, u64)> = None;
        for (idx, out) in tx.outputs.iter().enumerate() {
            if out.script_pubkey == expected_spk && out.value >= amount_sats {
                matched = Some((idx as u32, out.value));
                break;
            }
        }
        let (vout, actual_sats) = matched.ok_or_else(|| {
            SwapError::InvalidProof(format!(
                "signed funding tx does not contain output matching expected P2TR scriptPubKey with >= {amount_sats} sats"
            ))
        })?;

        Ok(PreparedBtcFundingTx {
            txid: tx.txid_hex(),
            vout,
            amount_sats: actual_sats,
            raw_tx_hex: signed_hex,
            start_height,
        })
    }

    /// Fetch raw serialized transaction hex (`getrawtransaction <txid> false [blockhash]`).
    /// Passing `Some(block_hash)` allows standard `bitcoind` nodes (`-txindex=0`) to serve
    /// confirmed transactions without requiring a global transaction index.
    pub fn get_raw_transaction_hex_in_block(
        &self,
        txid: &str,
        block_hash: Option<&str>,
    ) -> Result<String, SwapError> {
        let params = match block_hash.filter(|s| !s.is_empty()) {
            Some(bh) => format!(r#"["{}",false,"{}"]"#, json_escape(txid), json_escape(bh)),
            None => format!(r#"["{}",false]"#, json_escape(txid)),
        };        let resp = self.call_raw("getrawtransaction", &params)?;
        extract_json_string(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing hex in getrawtransaction: {resp}")))
    }

    /// Fetch raw serialized transaction hex (`getrawtransaction <txid> false`).
    pub fn get_raw_transaction_hex(&self, txid: &str) -> Result<String, SwapError> {
        self.get_raw_transaction_hex_in_block(txid, None)
    }

    /// Query confirmation count for a transaction (`getrawtransaction <txid> true [blockhash]`).
    /// Returns `0` if the transaction is currently in the mempool (unconfirmed).
    pub fn get_raw_transaction_confirmations_in_block(
        &self,
        txid: &str,
        block_hash: Option<&str>,
    ) -> Result<u64, SwapError> {
        let params = match block_hash.filter(|s| !s.is_empty()) {
            Some(bh) => format!(r#"["{}",true,"{}"]"#, json_escape(txid), json_escape(bh)),
            None => format!(r#"["{}",true]"#, json_escape(txid)),
        };        let resp = self.call_raw("getrawtransaction", &params)?;
        Ok(extract_json_u64(&resp, "confirmations").unwrap_or(0))
    }

    /// Query confirmation count for a transaction (`getrawtransaction <txid> true`).
    pub fn get_raw_transaction_confirmations(&self, txid: &str) -> Result<u64, SwapError> {
        self.get_raw_transaction_confirmations_in_block(txid, None)
    }
    /// Locate the `(vout, value_sats)` in `txid` matching `expected_spk` by deserializing the raw tx.
    pub fn find_vout_for_script_pubkey(
        &self,
        txid: &str,
        expected_spk: &[u8],
    ) -> Result<(u32, u64), SwapError> {
        let raw_hex = self.get_raw_transaction_hex(txid)?;
        let raw_bytes = mastercoin_wire::hex::decode(&raw_hex)
            .map_err(|e| SwapError::Rpc(format!("invalid raw tx hex: {e}")))?;
        let tx = mastercoin_wire::tx::Transaction::deserialize(&raw_bytes)
            .map_err(|e| SwapError::Rpc(format!("deserialize raw tx {txid}: {e}")))?;
        for (idx, out) in tx.outputs.iter().enumerate() {
            if out.script_pubkey == expected_spk {
                return Ok((idx as u32, out.value));
            }
        }
        Err(SwapError::InvalidProof(format!(
            "tx {txid} has no output matching expected scriptPubKey"
        )))
    }

    /// Query `getblockhash <height>`.
    pub fn get_block_hash(&self, height: u64) -> Result<String, SwapError> {
        let params = format!("[{height}]");
        let resp = self.call_raw("getblockhash", &params)?;
        extract_json_string(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing hash in getblockhash: {resp}")))
    }

    /// Return txids in a block (`getblock <hash> 1`).
    pub fn get_block_txids(&self, block_hash: &str) -> Result<Vec<String>, SwapError> {
        let params = format!(r#"["{}",1]"#, json_escape(block_hash));
        let resp = self.call_raw("getblock", &params)?;
        Ok(extract_json_string_array(&resp, "tx"))
    }

    /// Whether `txid` is currently in the mempool (`getmempoolentry`,
    /// 1 RPC). Any error (not in mempool is RPC -5) reports `false`:
    /// callers use this only to skip scans, and a false negative just
    /// falls back to their other bounded checks.
    pub fn is_in_mempool(&self, txid: &str) -> bool {
        if txid.is_empty() {
            return false;
        }
        let params = format!(r#"["{}"]"#, json_escape(txid));
        // Require a real entry shape, not just transport success:
        // a node (or test double) that answers unknown methods
        // with a success-shaped envelope must not fake presence.
        matches!(
            self.call_raw("getmempoolentry", &params),
            Ok(ref resp) if resp.contains(r#""vsize""#) && !resp.contains(r#""result":null"#)
        )
    }

    /// Return current mempool txids (`getrawmempool false`).
    pub fn get_raw_mempool(&self) -> Result<Vec<String>, SwapError> {
        let resp = self.call_raw("getrawmempool", "[false]")?;
        Ok(extract_json_string_array(&resp, "result"))
    }

    /// Scan a single block using `getblock <hash> 2` (verbosity 2:
    /// 1 RPC call per block returning decoded txs + `vin` outpoints,
    /// compatible with `-txindex=0`). Returns the `txid` of the first
    /// transaction whose `vin` spends `(funding_txid, funding_vout)`.
    pub fn find_spending_txid_in_block(
        &self,
        block_hash: &str,
        funding_txid: &str,
        funding_vout: u32,
    ) -> Result<Option<String>, SwapError> {
        let target_outpoint =
            mastercoin_wire::tx::OutPoint::from_display_hex(funding_txid, funding_vout)
                .map_err(|e| SwapError::InvalidProof(format!("invalid funding_txid: {e}")))?;
        let target_txid_hex = target_outpoint.display_txid();
        let params = format!(r#"["{}",2]"#, json_escape(block_hash));
        let resp = self.call_raw("getblock", &params)?;
        find_spending_txid_in_block_json(&resp, &target_txid_hex, funding_vout)
    }

    /// Scan mempool and blocks from `start_height..=tip` for a transaction spending
    /// `(funding_txid, funding_vout)`, returning `(spending_txid, confirming_block_hash)`.
    /// Uses `getblock <hash> 2` (1 RPC per block, works with `-txindex=0`,
    /// bounded by [`MAX_SPEND_SCAN_BLOCKS`]). Mempool scanning is bounded
    /// separately by [`MAX_SPEND_SCAN_TX_FETCHES`] so a full mempool never
    /// starves confirmed block discovery.
    pub fn find_spending_txid_with_block(
        &self,
        funding_txid: &str,
        funding_vout: u32,
        start_height: u64,
    ) -> Result<Option<(String, Option<String>)>, SwapError> {
        self.find_spending_txid_with_block_bounded(
            funding_txid,
            funding_vout,
            start_height,
            true,
            MAX_SPEND_SCAN_TX_FETCHES,
        )
    }

    /// Bounded variant of [`Self::find_spending_txid_with_block`]:
    /// confirmed blocks are scanned tip-backwards using `getblock <hash> 2`
    /// (1 RPC per block, bounded independently by [`MAX_SPEND_SCAN_BLOCKS`],
    /// never capped by `max_mempool_tx_fetches`). Mempool scanning inspects
    /// at most `max_mempool_tx_fetches` raw transactions via
    /// `getrawtransaction`. With `include_mempool` the mempool is scanned
    /// first (with its separate budget) and blocks are always scanned
    /// afterwards if the mempool scan finds nothing; without it (caller
    /// already proved a confirmed spend) blocks are scanned first and
    /// `getrawmempool` runs only as a bounded fallback when the block scan
    /// finds nothing or cannot run.
    pub fn find_spending_txid_with_block_bounded(
        &self,
        funding_txid: &str,
        funding_vout: u32,
        start_height: u64,
        include_mempool: bool,
        max_mempool_tx_fetches: usize,
    ) -> Result<Option<(String, Option<String>)>, SwapError> {
        let target_outpoint =
            mastercoin_wire::tx::OutPoint::from_display_hex(funding_txid, funding_vout)
                .map_err(|e| SwapError::InvalidProof(format!("invalid funding_txid: {e}")))?;
        let target_txid_hex = target_outpoint.display_txid();

        let check_mempool_txid = |txid: &str| -> bool {
            let Ok(raw_hex) = self.get_raw_transaction_hex_in_block(txid, None) else {
                return false;
            };
            let Ok(raw) = mastercoin_wire::hex::decode(&raw_hex) else {
                return false;
            };
            let Ok(tx) = mastercoin_wire::tx::Transaction::deserialize(&raw) else {
                return false;
            };
            tx.inputs
                .iter()
                .any(|inp| inp.previous_output == target_outpoint)
        };

        let scan_mempool = || -> Option<String> {
            if max_mempool_tx_fetches == 0 {
                return None;
            }
            let mut fetches = 0usize;
            if let Ok(mempool) = self.get_raw_mempool() {
                for txid in mempool {
                    if fetches >= max_mempool_tx_fetches {
                        return None;
                    }
                    fetches += 1;
                    if check_mempool_txid(&txid) {
                        return Some(txid);
                    }
                }
            }
            None
        };
        let scan_blocks = || -> Result<Option<(String, String)>, SwapError> {
            let tip = self.get_block_count()?;
            let min_from = tip.saturating_sub(MAX_SPEND_SCAN_BLOCKS);
            let from = start_height.max(min_from).min(tip);
            for h in (from..=tip).rev() {
                let bhash = self.get_block_hash(h)?;
                if let Some(txid) =
                    self.find_spending_txid_in_block(&bhash, &target_txid_hex, funding_vout)?
                {
                    return Ok(Some((txid, bhash)));
                }
            }
            Ok(None)
        };

        if include_mempool {
            if let Some(txid) = scan_mempool() {
                return Ok(Some((txid, None)));
            }
            return Ok(scan_blocks()?.map(|(t, b)| (t, Some(b))));
        }
        // Confirmed-spend mode: blocks first, so the common case
        // never touches `getrawmempool`. Only when the block scan
        // finds nothing (or cannot run) fall back to a bounded
        // mempool scan — the spend may have been reorged back into
        // the mempool between the caller's `gettxout` proof and
        // this scan.
        match scan_blocks() {
            Ok(Some((txid, bhash))) => Ok(Some((txid, Some(bhash)))),
            Ok(None) => Ok(scan_mempool().map(|t| (t, None))),
            Err(block_err) => match scan_mempool() {
                Some(txid) => Ok(Some((txid, None))),
                None => Err(block_err),
            },
        }
    }

    /// Scan mempool and blocks from `start_height..=tip` for a transaction spending `(funding_txid, funding_vout)`.
    pub fn find_spending_txid(
        &self,
        funding_txid: &str,
        funding_vout: u32,
        start_height: u64,
    ) -> Result<Option<String>, SwapError> {
        Ok(self
            .find_spending_txid_with_block(funding_txid, funding_vout, start_height)?
            .map(|(txid, _)| txid))
    }
    /// Mine `blocks` on regtest (`generatetoaddress <blocks> <address>`).
    pub fn generate_to_address(&self, blocks: u32, address: &str) -> Result<Vec<String>, SwapError> {
        let params = format!(r#"[{},"{}"]"#, blocks, json_escape(address));
        let resp = self.call_raw("generatetoaddress", &params)?;
        Ok(extract_json_string_array(&resp, "result"))
    }

    /// Query Omni / Mastercoin property balance at `address` via `omni_getbalance`, returning base atomic units
    /// (8-decimal willets when the returned `"balance"` string contains `'.'`, or integer units for indivisible tokens).
    pub fn omni_get_balance_atomic(&self, address: &str, property_id: u32) -> Result<u64, SwapError> {
        let params = format!(r#"["{}",{}]"#, json_escape(address), property_id);
        let resp = self.call_raw("omni_getbalance", &params)?;
        let bal_str = extract_json_string(&resp, "balance")
            .ok_or_else(|| SwapError::Rpc(format!("missing balance in omni_getbalance: {resp}")))?;
        parse_omni_balance_atomic(&bal_str)
    }

    /// Send an Omni / Mastercoin property via `omni_send <from> <to> <property_id> <amount_str>`.
    pub fn omni_send(
        &self,
        from_address: &str,
        to_address: &str,
        property_id: u32,
        amount_str: &str,
    ) -> Result<String, SwapError> {
        let params = format!(
            r#"["{}","{}",{},"{}"]"#,
            json_escape(from_address),
            json_escape(to_address),
            property_id,
            json_escape(amount_str)
        );
        let resp = self.call_raw("omni_send", &params)?;
        extract_json_string(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing txid in omni_send: {resp}")))
    }

    /// Inspect an Omni / Mastercoin transaction via `omni_gettransaction <txid>`.
    /// Returns `Ok(Some((valid, property_id, amount_atomic, confirmations)))` when `omnicored`
    /// returns a structured Omni transaction object, or `Ok(None)` when the endpoint does not
    /// return an Omni transaction object.
    pub fn omni_get_transaction_info(
        &self,
        txid: &str,
    ) -> Result<Option<(bool, u32, u64, u64)>, SwapError> {
        let params = format!(r#"["{}"]"#, json_escape(txid));
        let Ok(resp) = self.call_raw("omni_gettransaction", &params) else {
            return Ok(None);
        };
        let valid = if resp.contains(r#""valid":true"#) || resp.contains(r#""valid": true"#) {
            true
        } else if resp.contains(r#""valid":false"#) || resp.contains(r#""valid": false"#) {
            false
        } else {
            return Ok(None);
        };
        let pid = extract_json_u64(&resp, "propertyid")
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let amount = extract_json_string(&resp, "amount")
            .and_then(|s| parse_omni_balance_atomic(&s).ok())
            .unwrap_or(0);
        let confs = extract_json_u64(&resp, "confirmations").unwrap_or(0);
        Ok(Some((valid, pid, amount, confs)))
    }
}

fn parse_omni_balance_atomic(s: &str) -> Result<u64, SwapError> {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return Err(SwapError::Rpc(format!("invalid omni balance '{s}'")));
    }
    if let Some((whole_s, frac_s)) = trimmed.split_once('.') {
        if frac_s.len() > 8 || !frac_s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(SwapError::Rpc(format!("invalid omni fractional balance '{s}'")));
        }
        let whole: u64 = whole_s
            .parse()
            .map_err(|_| SwapError::Rpc(format!("invalid omni whole balance '{s}'")))?;
        let mut frac_padded = String::with_capacity(8);
        frac_padded.push_str(frac_s);
        while frac_padded.len() < 8 {
            frac_padded.push('0');
        }
        let frac: u64 = frac_padded
            .parse()
            .map_err(|_| SwapError::Rpc(format!("invalid omni frac '{s}'")))?;
        whole
            .checked_mul(100_000_000)
            .and_then(|v| v.checked_add(frac))
            .ok_or_else(|| SwapError::Rpc(format!("omni balance overflow '{s}'")))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|_| SwapError::Rpc(format!("invalid indivisible omni balance '{s}'")))
    }}

/// Escape a string for safe inclusion inside a JSON string literal.
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Format satoshis as an exact 8-decimal BTC JSON number string (no float precision loss).
pub fn format_sats_as_btc(sats: u64) -> String {
    let whole = sats / 100_000_000;
    let frac = sats % 100_000_000;
    format!("{whole}.{frac:08}")
}

fn extract_json_string_array(json: &str, key: &str) -> Vec<String> {
    let needle = format!(r#""{}""#, key);
    let Some(idx) = json.find(&needle) else {
        return Vec::new();
    };
    let rest = &json[idx + needle.len()..];
    let Some(lb) = rest.find('[') else {
        return Vec::new();
    };
    let after = &rest[lb + 1..];
    let Some(rb) = after.find(']') else {
        return Vec::new();
    };
    let inside = &after[..rb];
    let mut out = Vec::new();
    let mut chars = inside.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' {
            let mut s = String::new();
            while let Some(ch) = chars.next() {
                if ch == '"' {
                    break;
                }
                s.push(ch);
            }
            if !s.is_empty() {
                out.push(s);
            }
        }
    }
    out
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!(r#""{}""#, key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{}""#, key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let inner = &after[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

/// Parse a decimal BTC JSON value (e.g. `0.00100000` or `1.5`) into exact satoshis without float rounding.
fn extract_btc_as_sats(json: &str, key: &str) -> Option<u64> {
    let needle = format!(r#""{}""#, key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let token: String = after
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if token.is_empty() {
        return None;
    }
    let (whole_str, frac_str) = match token.split_once('.') {
        Some((w, f)) => (w, f),
        None => (token.as_str(), ""),
    };
    let whole: u64 = if whole_str.is_empty() {
        0
    } else {
        whole_str.parse().ok()?
    };
    let mut frac_padded = String::with_capacity(8);
    for ch in frac_str.chars().take(8) {
        frac_padded.push(ch);
    }
    while frac_padded.len() < 8 {
        frac_padded.push('0');
    }
    let frac: u64 = frac_padded.parse().ok()?;
    whole.checked_mul(100_000_000)?.checked_add(frac)
}

/// Maximum JSON nesting depth allowed when parsing `getblock <hash> 2`.
const MAX_JSON_DEPTH: usize = 64;

/// Minimal zero-dependency, nesting-aware JSON cursor for parsing
/// `getblock <hash> 2` responses without confusing nested keys or
/// blowing the stack on adversarial payloads.
struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, expected: u8) -> Result<(), SwapError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(SwapError::Rpc(format!(
                "malformed getblock verbosity-2 JSON: expected '{}' at byte {}",
                expected as char, self.pos
            ))),
        }
    }

    /// Scan a JSON string literal starting at `"`, returning
    /// `(inner_start, inner_end, has_escape)`.
    fn scan_string(&mut self) -> Result<(usize, usize, bool), SwapError> {
        self.skip_ws();
        self.expect(b'"')?;
        let start = self.pos;
        let mut has_escape = false;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                let end = self.pos;
                self.pos += 1;
                return Ok((start, end, has_escape));
            }
            if b == b'\\' {
                has_escape = true;
                self.pos += 1;
                let esc = self
                    .bytes
                    .get(self.pos)
                    .copied()
                    .ok_or_else(|| SwapError::Rpc("unterminated escape in JSON".to_string()))?;
                if esc == b'u' {
                    if self.pos + 5 > self.bytes.len()
                        || !self.bytes[self.pos + 1..self.pos + 5]
                            .iter()
                            .all(|c| c.is_ascii_hexdigit())
                    {
                        return Err(SwapError::Rpc("invalid \\u escape in JSON".to_string()));
                    }
                    self.pos += 5;
                } else if matches!(
                    esc,
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't'
                ) {
                    self.pos += 1;
                } else {
                    return Err(SwapError::Rpc("invalid escape sequence in JSON".to_string()));
                }
            } else if b < 0x20 {
                return Err(SwapError::Rpc(
                    "unescaped control character in JSON string".to_string(),
                ));
            } else {
                self.pos += 1;
            }
        }
        Err(SwapError::Rpc("unterminated string in JSON".to_string()))
    }

    /// Parse a plain (unescaped) JSON string slice.
    fn parse_plain_str(&mut self) -> Result<Option<&'a str>, SwapError> {
        let (start, end, has_escape) = self.scan_string()?;
        if has_escape {
            return Ok(None);
        }
        let s = std::str::from_utf8(&self.bytes[start..end])
            .map_err(|_| SwapError::Rpc("invalid utf-8 in JSON string".to_string()))?;
        Ok(Some(s))
    }

    fn skip_number(&mut self) -> Result<(), SwapError> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let int_start = self.pos;
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(SwapError::Rpc("leading zero in JSON number".to_string()));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(SwapError::Rpc(format!(
                    "malformed JSON number at byte {}",
                    self.pos
                )));
            }
        }
        if self.pos == int_start {
            return Err(SwapError::Rpc("empty JSON number".to_string()));
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(SwapError::Rpc("malformed JSON fraction".to_string()));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(SwapError::Rpc("malformed JSON exponent".to_string()));
            }
        }
        Ok(())
    }

    /// Parse an exact non-negative RFC 8259 integer fitting in `u32`.
    /// Non-integer / negative / overflowing / non-numeric values are
    /// skipped cleanly and return `Ok(None)`.
    fn parse_u32_exact(&mut self, depth: usize) -> Result<Option<u32>, SwapError> {
        self.skip_ws();
        if !matches!(self.peek(), Some(b'0'..=b'9')) {
            self.skip_value(depth + 1)?;
            return Ok(None);
        }
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        let end = self.pos;
        match self.peek() {
            Some(b'.' | b'e' | b'E') => {
                // Rewind and consume via strict JSON number validator.
                self.pos = start;
                self.skip_number()?;
                return Ok(None);
            }
            None | Some(b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n') => {}
            _ => {
                return Err(SwapError::Rpc(format!(
                    "malformed JSON number at byte {}",
                    self.pos
                )));
            }
        }
        if end - start > 1 && self.bytes[start] == b'0' {
            return Ok(None);
        }
        let s = std::str::from_utf8(&self.bytes[start..end])
            .map_err(|_| SwapError::Rpc("invalid utf-8 in JSON integer".to_string()))?;
        Ok(s.parse::<u32>().ok())
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), SwapError> {
        if depth > MAX_JSON_DEPTH {
            return Err(SwapError::Rpc(
                "getblock verbosity-2 JSON exceeded maximum nesting depth".to_string(),
            ));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                self.scan_string()?;
                Ok(())
            }
            Some(b'{') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.scan_string()?;
                    self.expect(b':')?;
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => {
                            return Err(SwapError::Rpc(
                                "malformed JSON object in getblock response".to_string(),
                            ));
                        }
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => {
                            return Err(SwapError::Rpc(
                                "malformed JSON array in getblock response".to_string(),
                            ));
                        }
                    }
                }
            }
            Some(b't') if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(())
            }
            Some(b'f') if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(())
            }
            Some(b'n') if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(())
            }
            Some(b'-' | b'0'..=b'9') => self.skip_number(),
            _ => Err(SwapError::Rpc(format!(
                "malformed JSON value at byte {}",
                self.pos
            ))),
        }
    }

    /// Iterate object key/value pairs at the current `{`.
    /// Calls `on_field(cursor, key)` for each field; the callback MUST
    /// consume the entire field value.
    fn for_each_object_field<F>(&mut self, mut on_field: F) -> Result<(), SwapError>
    where
        F: FnMut(&mut Self, Option<&'a str>) -> Result<(), SwapError>,
    {
        self.expect(b'{')?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            let key = self.parse_plain_str()?;
            self.expect(b':')?;
            on_field(self, key)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => {
                    return Err(SwapError::Rpc(
                        "malformed JSON object in getblock response".to_string(),
                    ));
                }
            }
        }
    }

    /// Iterate array elements at the current `[`.
    /// Calls `on_elem(cursor)` for each element; the callback MUST
    /// consume the entire element value.
    fn for_each_array_elem<F>(&mut self, mut on_elem: F) -> Result<(), SwapError>
    where
        F: FnMut(&mut Self) -> Result<(), SwapError>,
    {
        self.expect(b'[')?;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            on_elem(self)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => {
                    return Err(SwapError::Rpc(
                        "malformed JSON array in getblock response".to_string(),
                    ));
                }
            }
        }
    }
}

/// Parse a `getblock <hash> 2` JSON-RPC response and return the `txid`
/// of the first transaction whose `vin` spends `(funding_txid, funding_vout)`.
/// Returns `Err` if the response is malformed or is not verbosity 2
/// (e.g., `result.tx` contains string txids from verbosity 1).
fn find_spending_txid_in_block_json(
    resp: &str,
    funding_txid: &str,
    funding_vout: u32,
) -> Result<Option<String>, SwapError> {
    let mut cursor = JsonCursor::new(resp);
    let mut found: Option<String> = None;
    let mut saw_result_tx = false;

    cursor.for_each_object_field(|c, key| {
        if key == Some("result") {
            c.skip_ws();
            if c.peek() != Some(b'{') {
                return Err(SwapError::Rpc(
                    "getblock verbosity-2 result is not an object".to_string(),
                ));
            }
            c.for_each_object_field(|c2, bkey| {
                if bkey == Some("tx") {
                    saw_result_tx = true;
                    c2.skip_ws();
                    if c2.peek() != Some(b'[') {
                        return Err(SwapError::Rpc(
                            "getblock verbosity-2 result.tx is not an array".to_string(),
                        ));
                    }
                    c2.for_each_array_elem(|c3| {
                        c3.skip_ws();
                        if c3.peek() != Some(b'{') {
                            return Err(SwapError::Rpc(
                                "getblock verbosity-2 tx entry is not an object".to_string(),
                            ));
                        }
                        let mut tx_txid: Option<&str> = None;
                        let mut matches_outpoint = false;
                        c3.for_each_object_field(|c4, tkey| match tkey {
                            Some("txid") => {
                                let s = c4.parse_plain_str()?.ok_or_else(|| {
                                    SwapError::Rpc(
                                        "escaped characters in getblock txid".to_string(),
                                    )
                                })?;
                                tx_txid = Some(s);
                                Ok(())
                            }
                            Some("vin") => {
                                c4.skip_ws();
                                if c4.peek() != Some(b'[') {
                                    return Err(SwapError::Rpc(
                                        "getblock verbosity-2 tx.vin is not an array".to_string(),
                                    ));
                                }
                                c4.for_each_array_elem(|c5| {
                                    c5.skip_ws();
                                    if c5.peek() != Some(b'{') {
                                        return Err(SwapError::Rpc(
                                            "getblock verbosity-2 vin entry is not an object"
                                                .to_string(),
                                        ));
                                    }
                                    let mut vin_txid_match = false;
                                    let mut vin_vout_match = false;
                                    c5.for_each_object_field(|c6, ikey| match ikey {
                                        Some("txid") => {
                                            c6.skip_ws();
                                            if c6.peek() == Some(b'"') {
                                                if let Some(s) = c6.parse_plain_str()? {
                                                    vin_txid_match =
                                                        s.eq_ignore_ascii_case(funding_txid);
                                                }
                                            } else {
                                                c6.skip_value(5)?;
                                            }
                                            Ok(())
                                        }
                                        Some("vout") => {
                                            vin_vout_match =
                                                c6.parse_u32_exact(5)? == Some(funding_vout);
                                            Ok(())
                                        }
                                        _ => c6.skip_value(5),
                                    })?;
                                    if vin_txid_match && vin_vout_match {
                                        matches_outpoint = true;
                                    }
                                    Ok(())
                                })
                            }
                            _ => c4.skip_value(3),
                        })?;
                        if matches_outpoint && found.is_none() {
                            let id = tx_txid.filter(|s| !s.is_empty()).ok_or_else(|| {
                                SwapError::Rpc(
                                    "matching getblock verbosity-2 tx missing txid".to_string(),
                                )
                            })?;
                            found = Some(id.to_string());
                        }
                        Ok(())
                    })
                } else {
                    c2.skip_value(2)
                }
            })
        } else {
            c.skip_value(1)
        }
    })?;

    cursor.skip_ws();
    if cursor.pos != cursor.bytes.len() {
        return Err(SwapError::Rpc(
            "trailing data in getblock verbosity-2 JSON".to_string(),
        ));
    }
    if !saw_result_tx {
        return Err(SwapError::Rpc(
            "getblock verbosity-2 response missing result.tx".to_string(),
        ));
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_json_escape_prevents_rpc_injection() {
        let malicious = "aa\",true],\"method\":\"sendtoaddress\"\n\t\\";
        let escaped = json_escape(malicious);
        assert!(!escaped.contains("\n"));
        assert!(!escaped.contains("\t"));
        assert_eq!(
            escaped,
            r#"aa\",true],\"method\":\"sendtoaddress\"\n\t\\"#
        );
    }

    #[test]
    fn getblock_v2_parser_matches_outpoint_independent_of_key_order() {
        let funding = "aa".repeat(32);
        let spend = "bb".repeat(32);
        let resp = format!(
            r#"{{"result":{{"hash":"cc","tx":[{{"txid":"coinbase","vin":[{{"coinbase":"0301","sequence":4294967295}}]}},{{"vin":[{{"vout":1,"txid":"{}"}},{{"scriptSig":{{"asm":"escaped \"quote\" \\\\"}},"vout":2,"txid":"{}"}}],"vout":[{{"value":0.001,"n":2,"txid":"{}"}}],"txid":"{spend}"}}]}},"error":null,"id":"m"}}"#,
            funding.to_ascii_uppercase(),
            funding.to_ascii_uppercase(),
            "dd".repeat(32),
        );
        // Exact (funding, 2) matches even with `vin` before `txid` and `vout` before `txid`.
        assert_eq!(
            find_spending_txid_in_block_json(&resp, &funding, 2).unwrap(),
            Some(spend)
        );
        // Wrong vout must not match.
        assert_eq!(
            find_spending_txid_in_block_json(&resp, &funding, 0).unwrap(),
            None
        );
        // Nested unrelated txid inside vout must not false-match.
        assert_eq!(
            find_spending_txid_in_block_json(&resp, &"dd".repeat(32), 2).unwrap(),
            None
        );
    }

    #[test]
    fn getblock_v2_parser_rejects_verbosity1_and_malformed_json() {
        let funding = "aa".repeat(32);
        let v1 = format!(r#"{{"result":{{"tx":["{}"]}},"error":null,"id":"m"}}"#, "bb".repeat(32));
        assert!(find_spending_txid_in_block_json(&v1, &funding, 0).is_err());

        let missing_tx = r#"{"result":{"hash":"aa"},"error":null,"id":"m"}"#;
        assert!(find_spending_txid_in_block_json(missing_tx, &funding, 0).is_err());

        let deep = format!(
            r#"{{"result":{{"tx":[{{"txid":"aa","vin":[],"extra":{}}}}},"error":null}}"#,
            format!("{}{}", "[".repeat(80), "]".repeat(80))
        );
        assert!(find_spending_txid_in_block_json(&deep, &funding, 0).is_err());

        // Non-integer / negative / leading-zero / overflowing vout values must not match.
        for bad_vout in ["-0", "0.0", "00", "4294967296", r#""0""#] {
            let bad = format!(
                r#"{{"result":{{"tx":[{{"txid":"bb","vin":[{{"txid":"{funding}","vout":{bad_vout}}}]}}]}},"error":null}}"#
            );
            assert_eq!(
                find_spending_txid_in_block_json(&bad, &funding, 0).unwrap(),
                None,
                "bad vout {bad_vout} must not match 0"
            );
        }
    }
}

#[cfg(test)]
mod socks5_isolation_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    /// Spawn a one-shot mock SOCKS5 server that selects `method`; when the
    /// method is 0x02 it also performs the RFC 1929 sub-negotiation and
    /// returns the received (username, password). Then it answers CONNECT
    /// with a success reply bound to 127.0.0.1:0.
    fn mock_socks5(method: u8) -> (String, thread::JoinHandle<Option<(String, String)>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock socks5");
        let addr = listener.local_addr().expect("local addr").to_string();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut greet = [0u8; 2];
            stream.read_exact(&mut greet).expect("greet hdr");
            assert_eq!(greet[0], 0x05);
            let nmethods = greet[1] as usize;
            let mut methods = vec![0u8; nmethods];
            stream.read_exact(&mut methods).expect("greet methods");
            assert!(methods.contains(&method), "client must offer selected method");
            stream.write_all(&[0x05, method]).expect("greet resp");
            let mut creds = None;
            if method == 0x02 {
                let mut hdr = [0u8; 2];
                stream.read_exact(&mut hdr).expect("rfc1929 hdr");
                assert_eq!(hdr[0], 0x01);
                let mut uname = vec![0u8; hdr[1] as usize];
                stream.read_exact(&mut uname).expect("rfc1929 uname");
                let mut plen = [0u8; 1];
                stream.read_exact(&mut plen).expect("rfc1929 plen");
                let mut passwd = vec![0u8; plen[0] as usize];
                stream.read_exact(&mut passwd).expect("rfc1929 passwd");
                stream.write_all(&[0x01, 0x00]).expect("rfc1929 resp");
                creds = Some((
                    String::from_utf8(uname).expect("uname utf8"),
                    String::from_utf8(passwd).expect("passwd utf8"),
                ));
            }
            // CONNECT request
            let mut hdr = [0u8; 4];
            stream.read_exact(&mut hdr).expect("connect hdr");
            assert_eq!(hdr[1], 0x01);
            match hdr[3] {
                0x01 => {
                    let mut skip = [0u8; 6];
                    stream.read_exact(&mut skip).expect("ipv4 tail");
                }
                0x03 => {
                    let mut len = [0u8; 1];
                    stream.read_exact(&mut len).expect("domain len");
                    let mut skip = vec![0u8; (len[0] as usize) + 2];
                    stream.read_exact(&mut skip).expect("domain tail");
                }
                other => panic!("unexpected atyp {other}"),
            }
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .expect("connect resp");
            creds
        });
        (addr, handle)
    }

    #[test]
    fn socks5_no_auth_still_works() {
        let (proxy, handle) = mock_socks5(0x00);
        let stream = connect_tcp_or_socks5("127.0.0.1:8332", Some(&proxy), 5_000);
        assert!(stream.is_ok(), "no-auth connect failed: {:?}", stream.err());
        assert_eq!(handle.join().expect("join"), None);
    }

    #[test]
    fn socks5_rfc1929_isolation_token_sent_as_password() {
        let (proxy, handle) = mock_socks5(0x02);
        let stream = connect_tcp_or_socks5_isolated(
            "example.onion:8332",
            Some(&proxy),
            5_000,
            Some("swap:abc123:btc"),
        );
        assert!(stream.is_ok(), "rfc1929 connect failed: {:?}", stream.err());
        let creds = handle.join().expect("join").expect("creds recorded");
        assert_eq!(creds.0, "mastercoin");
        assert_eq!(creds.1, "swap:abc123:btc");
    }

    #[test]
    fn onion_target_refused_without_proxy() {
        let err = connect_tcp_or_socks5("abcdefghijklmnop.onion:8332", None, 500)
            .expect_err("onion without proxy must be refused");
        assert!(format!("{err}").contains(".onion"), "unexpected error: {err}");
        let err2 = connect_tcp_or_socks5_isolated("abcdefghijklmnop.onion:8332", None, 500, Some("tok"))
            .expect_err("isolated onion without proxy must be refused");
        assert!(format!("{err2}").contains(".onion"));
    }

    #[test]
    fn probe_reports_methods() {
        let (proxy, handle) = mock_socks5(0x00);
        // probe opens two connections; the one-shot mock serves the first.
        // Use a dedicated listener pair instead: accept the no-auth probe only.
        drop(handle);
        drop(proxy);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind probe mock");
        let addr = listener.local_addr().expect("addr").to_string();
        let server = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut greet = [0u8; 2];
                stream.read_exact(&mut greet).expect("hdr");
                let mut methods = vec![0u8; greet[1] as usize];
                stream.read_exact(&mut methods).expect("methods");
                let selected = methods[0];
                stream.write_all(&[0x05, selected]).expect("resp");
            }
        });
        let probe = probe_socks5(&addr, 5_000);
        server.join().expect("server join");
        assert!(probe.reachable);
        assert!(probe.no_auth_supported);
        assert!(probe.rfc1929_supported);
    }
}
