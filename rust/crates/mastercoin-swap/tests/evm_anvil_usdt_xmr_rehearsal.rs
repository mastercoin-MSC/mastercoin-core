//! Local Anvil rehearsal of the USDT <-> XMR atomic swap (claim and early refund).
//!
//! Spawns `anvil --chain-id 421614` on an ephemeral loopback port, deploys
//! `MastercoinXmrEvmSwap` and `MockNoReturnUSDT`, then runs two full swaps
//! through the real `EvmAdapter`, 128-round cross-curve DLEQ proofs, and
//! Monero spend-key reconstruction. Skips only when Anvil is absent.

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use mastercoin_swap::adapter::evm::{
    chain_by_id, commitment_from_secp_point, timelocks_for, EvmAdapter, EvmLockParams,
};
use mastercoin_swap::adapter::evm_rpc::{
    abi_encode_erc20_allowance, abi_encode_erc20_approve, abi_selector, parse_eth_address,
    EvmRpcClient,
};
use mastercoin_swap::adapter::{CounterpartySettlementAdapter, CounterpartySettlementStatus};
use mastercoin_swap::dleq::{
    ed_add, ed_bytes_to_point, ed_point_to_bytes, generate_adaptor_secret, prove_cross_curve_dleq,
    verify_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS,
};
use mastercoin_swap::monero_leg::{
    combine_monero_spend_keys_from_shares_be, monero_public_from_secret_le, MoneroNetwork,
};
use mastercoin_swap::secp340::{mul_g_ct, Scalar};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

const CHAIN_ID: u64 = 421_614;
const SWAP1_AMOUNT: u128 = 1_000_000_000;
const SWAP2_AMOUNT: u128 = 500_000_000;
const MINT_AMOUNT: u128 = 2_000_000_000;
const STALE_ALLOWANCE: u128 = 1;

/// Foundry Anvil default account #0. Disposable local test key, never a real wallet.
const ALICE_SK_HEX: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
/// Foundry Anvil default account #1. Disposable local test key, never a real wallet.
const BOB_SK_HEX: &str = "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";

const EMBEDDED_ESCROW_CREATION: &str = "0x608060405234801561000f575f80fd5b506114b38061001d5f395ff3fe60806040526004361061009a575f3560e01c8063aebcbf9b11610062578063aebcbf9b14610149578063c7b72a4f1461016c578063d2b2a10c1461018b578063d69c3d30146101b6578063e32e13eb146101ca578063eb84e7f2146101fd575f80fd5b80633ab37a211461009e57806378d0059a146100bf57806399e72302146100de578063a035fb3b146100fd578063ac78dd6914610136575b5f80fd5b3480156100a9575f80fd5b506100bd6100b8366004610ff2565b610238565b005b3480156100ca575f80fd5b506100bd6100d936600461102f565b610453565b3480156100e9575f80fd5b506100bd6100f8366004610ff2565b61054f565b348015610108575f80fd5b5061011c610117366004611067565b61072e565b604080519283526020830191909152015b60405180910390f35b61011c610144366004611119565b6107f5565b348015610154575f80fd5b5061015e61012c81565b60405190815260200161012d565b348015610177575f80fd5b5061015e6101863660046111c8565b610816565b348015610196575f80fd5b5061015e6101a5366004611270565b60026020525f908152604090205481565b3480156101c1575f80fd5b5061015e5f5481565b3480156101d5575f80fd5b5061015e7f29c9a64db7e8ee222e4c6fb73fbd0cf204e6764c4e43cb9a4895905131dc37a181565b348015610208575f80fd5b5061022b610217366004611270565b60016020525f908152604090205460ff1681565b60405161012d919061129b565b5f61024b610186368690038601866111c8565b5f8181526001602052604090205490915060ff16600281600481111561027357610273611287565b148015610298575061028c610100860160e087016112c1565b6001600160401b031642105b806102fb575060018160048111156102b2576102b2611287565b1480156102d757506102ca60e0860160c087016112c1565b6001600160401b03164210155b80156102fb57506102ef610100860160e087016112c1565b6001600160401b031642105b6103185760405163e82a532960e01b815260040160405180910390fd5b5f6001600160a01b0384161561032e578361033e565b61033e60408701602088016112da565b905061035060408701602088016112da565b6001600160a01b0316816001600160a01b031614158015610392575061037c60408701602088016112da565b6001600160a01b0316336001600160a01b031614155b156103b05760405163e4bc2d0b60e01b815260040160405180910390fd5b6103c9856103c460a0890160808a016112da565b61086b565b5f838152600160209081526040808320805460ff19166003179055600282529182902087905590518681526001600160a01b0383169185917f612171b488e5dbd75883d2df4a36f8c4209285149044c94b6d9865e4436458ca91015b60405180910390a361044b61044060608801604089016112da565b8288606001356109aa565b505050505050565b61046060208201826112da565b6001600160a01b0316336001600160a01b031614610490576040516282b42960e81b815260040160405180910390fd5b5f6104a3610186368490038401846111c8565b905060015f8281526001602052604090205460ff1660048111156104c9576104c9611287565b1415806104ee57506104e160e0830160c084016112c1565b6001600160401b03164210155b1561050c5760405163e82a532960e01b815260040160405180910390fd5b5f81815260016020526040808220805460ff191660021790555182917fe017270ba635111ebabfc52b077e63ca3134d558a8cecd8a60efd0822d28d9f191a25050565b5f610562610186368690038601866111c8565b5f8181526001602081905260409091205491925060ff9091169081600481111561058e5761058e611287565b1480156105b257506105a660e0860160c087016112c1565b6001600160401b031642105b8061060e575060018160048111156105cc576105cc611287565b14806105e9575060028160048111156105e7576105e7611287565b145b801561060e5750610601610100860160e087016112c1565b6001600160401b03164210155b61062b5760405163e82a532960e01b815260040160405180910390fd5b5f6001600160a01b03841615610641578361064e565b61064e60208701876112da565b905061065d60208701876112da565b6001600160a01b0316816001600160a01b03161415801561069c575061068660208701876112da565b6001600160a01b0316336001600160a01b031614155b156106ba5760405163e4bc2d0b60e01b815260040160405180910390fd5b6106ce856103c460c0890160a08a016112da565b5f838152600160209081526040808320805460ff19166004179055600282529182902087905590518681526001600160a01b0383169185917f4963230e44e811fe03d2538d18f9026299457ef6a4819fbeddea32635095b57f9101610425565b5f806001600160a01b038c166107575760405163d92e233d60e01b815260040160405180910390fd5b60405163d505accf60e01b8152336004820152306024820152604481018c90526064810187905260ff8616608482015260a4810185905260c481018490526001600160a01b038d169063d505accf9060e4015f604051808303815f87803b1580156107c0575f80fd5b505af19250505080156107d1575060015b506107e18d8d8d8d8d8d8d610a41565b915091509b509b9950505050505050505050565b5f8061080689898989898989610a41565b9150915097509795505050505050565b5f7f29c9a64db7e8ee222e4c6fb73fbd0cf204e6764c4e43cb9a4895905131dc37a146308460405160200161084e9493929190611380565b604051602081830303815290604052805190602001209050919050565b8180158061088b575070014551231950b75fc4402da1732fc9bebe198110155b156108a95760405163abab6bd760e01b815260040160405180910390fd5b5f600181601b7f79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179870014551231950b75fc4402da1732fc9bebe197f79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817988709604080515f8152602081018083529590955260ff909316928401929092526060830152608082015260a0016020604051602081039080840390855afa158015610951573d5f803e3d5ffd5b5050604051601f1901519150506001600160a01b03811615806109865750826001600160a01b0316816001600160a01b031614155b156109a45760405163162c5b6560e01b815260040160405180910390fd5b50505050565b6001600160a01b038316610a28575f826001600160a01b0316826040515f6040518083038185875af1925050503d805f8114610a01576040519150601f19603f3d011682016040523d82523d5f602084013e610a06565b606091505b50509050806109a457604051630db2c7f160e31b815260040160405180910390fd5b610a3c6001600160a01b0384168383610e36565b505050565b5f806001600160a01b0389161580610a6057506001600160a01b038616155b80610a7257506001600160a01b038516155b15610a905760405163d92e233d60e01b815260040160405180910390fd5b846001600160a01b0316866001600160a01b031603610ac257604051634f3b07d560e01b815260040160405180910390fd5b336001600160a01b038a1603610aeb5760405163e7c7d7b160e01b815260040160405180910390fd5b865f03610b0b57604051631f2a200560e01b815260040160405180910390fd5b610b1761012c426113c8565b846001600160401b03161080610b495750610b3d61012c6001600160401b0386166113c8565b836001600160401b0316105b15610b6757604051636addb6c760e01b815260040160405180910390fd5b5f80549080610b75836113e1565b9190505590505f604051806101200160405280336001600160a01b031681526020018b6001600160a01b031681526020018a6001600160a01b03168152602001898152602001886001600160a01b03168152602001876001600160a01b03168152602001866001600160401b03168152602001856001600160401b03168152602001838152509050610c0681610816565b92505f808481526001602052604090205460ff166004811115610c2b57610c2b611287565b14610c495760405163e82a532960e01b815260040160405180910390fd5b5f838152600160208190526040909120805460ff191690911790556001600160a01b038916610c9757873414610c9257604051630772327b60e01b815260040160405180910390fd5b610ddd565b3415610cb65760405163bd28e88960e01b815260040160405180910390fd5b6040516370a0823160e01b81523060048201525f906001600160a01b038b16906370a0823190602401602060405180830381865afa158015610cfa573d5f803e3d5ffd5b505050506040513d601f19601f82011682018060405250810190610d1e91906113f9565b9050610d356001600160a01b038b1633308c610e87565b6040516370a0823160e01b81523060048201525f9082906001600160a01b038d16906370a0823190602401602060405180830381865afa158015610d7b573d5f803e3d5ffd5b505050506040513d601f19601f82011682018060405250810190610d9f91906113f9565b610da99190611410565b9050898114610dda57604051636b74b9c960e01b8152600481018b9052602481018290526044015b60405180910390fd5b50505b896001600160a01b0316336001600160a01b0316847f820742625764f1de13428a76cb9c622a2ac9b673f71a76395fa6dd4fb581196d84604051610e219190611423565b60405180910390a45097509795505050505050565b6040516001600160a01b038316602482015260448101829052610a3c90849060640160408051601f198184030181529190526020810180516001600160e01b031663a9059cbb60e01b179052610edc565b6040516001600160a01b03808516602483015283166044820152606481018290526109a490859060840160408051601f198184030181529190526020810180516001600160e01b03166323b872dd60e01b1790525b816001600160a01b03163b5f03610f1157604051635274afe760e01b81526001600160a01b0383166004820152602401610dd1565b5f80836001600160a01b031683604051610f2b9190611432565b5f604051808303815f865af19150503d805f8114610f64576040519150601f19603f3d011682016040523d82523d5f602084013e610f69565b606091505b5091509150811580610f975750805115801590610f97575080806020019051810190610f95919061145e565b155b156109a457604051635274afe760e01b81526001600160a01b0385166004820152602401610dd1565b5f6101208284031215610fd1575f80fd5b50919050565b80356001600160a01b0381168114610fed575f80fd5b919050565b5f805f6101608486031215611005575f80fd5b61100f8585610fc0565b925061012084013591506110266101408501610fd7565b90509250925092565b5f6101208284031215611040575f80fd5b61104a8383610fc0565b9392505050565b80356001600160401b0381168114610fed575f80fd5b5f805f805f805f805f805f6101608c8e031215611082575f80fd5b61108b8c610fd7565b9a5061109960208d01610fd7565b995060408c013598506110ae60608d01610fd7565b97506110bc60808d01610fd7565b96506110ca60a08d01611051565b95506110d860c08d01611051565b945060e08c013593506101008c013560ff811681146110f5575f80fd5b809350506101208c013591506101408c013590509295989b509295989b9093969950565b5f805f805f805f60e0888a03121561112f575f80fd5b61113888610fd7565b965061114660208901610fd7565b95506040880135945061115b60608901610fd7565b935061116960808901610fd7565b925061117760a08901611051565b915061118560c08901611051565b905092959891949750929550565b60405161012081016001600160401b03811182821017156111c257634e487b7160e01b5f52604160045260245ffd5b60405290565b5f61012082840312156111d9575f80fd5b6111e1611193565b6111ea83610fd7565b81526111f860208401610fd7565b602082015261120960408401610fd7565b60408201526060830135606082015261122460808401610fd7565b608082015261123560a08401610fd7565b60a082015261124660c08401611051565b60c082015261125760e08401611051565b60e0820152610100928301359281019290925250919050565b5f60208284031215611280575f80fd5b5035919050565b634e487b7160e01b5f52602160045260245ffd5b60208101600583106112bb57634e487b7160e01b5f52602160045260245ffd5b91905290565b5f602082840312156112d1575f80fd5b61104a82611051565b5f602082840312156112ea575f80fd5b61104a82610fd7565b80516001600160a01b0390811683526020808301518216908401526040808301518216908401526060808301519084015260808083015182169084015260a080830151918216908401525060c081015161135860c08401826001600160401b03169052565b5060e081015161137360e08401826001600160401b03169052565b5061010090810151910152565b848152602081018490526001600160a01b038316604082015261018081016113ab60608301846112f3565b95945050505050565b634e487b7160e01b5f52601160045260245ffd5b808201808211156113db576113db6113b4565b92915050565b5f600182016113f2576113f26113b4565b5060010190565b5f60208284031215611409575f80fd5b5051919050565b818103818111156113db576113db6113b4565b61012081016113db82846112f3565b5f82515f5b818110156114515760208186018101518583015201611437565b505f920191825250919050565b5f6020828403121561146e575f80fd5b8151801515811461104a575f80fdfea2646970667358221220d232d938f7fe6f63f34d4046c5e42752dd9de2dd3a707c89a1ddb61503044f2264736f6c63430008180033";
const EMBEDDED_USDT_CREATION: &str = "0x608060405234801561000f575f80fd5b5061047e8061001d5f395ff3fe608060405234801561000f575f80fd5b5060043610610060575f3560e01c8063095ea7b31461006457806323b872dd1461009d57806340c10f19146100b057806370a08231146100c3578063a9059cbb146100f4578063dd62ed3e14610107575b5f80fd5b61009b610072366004610356565b335f9081526001602090815260408083206001600160a01b039590951683529390529190912055565b005b61009b6100ab36600461037e565b610131565b61009b6100be366004610356565b610279565b6100e26100d13660046103b7565b5f6020819052908152604090205481565b60405190815260200160405180910390f35b61009b610102366004610356565b6102a9565b6100e26101153660046103d7565b600160209081525f928352604080842090915290825290205481565b6001600160a01b0383165f9081526001602090815260408083203384529091529020548111156101945760405162461bcd60e51b8152602060048201526009602482015268616c6c6f77616e636560b81b60448201526064015b60405180910390fd5b6001600160a01b0383165f908152600160209081526040808320338452909152812080548392906101c690849061041c565b90915550506001600160a01b0383165f9081526020819052604090205481111561021c5760405162461bcd60e51b815260206004820152600760248201526662616c616e636560c81b604482015260640161018b565b6001600160a01b0383165f908152602081905260408120805483929061024390849061041c565b90915550506001600160a01b0382165f908152602081905260408120805483929061026f908490610435565b9091555050505050565b6001600160a01b0382165f90815260208190526040812080548392906102a0908490610435565b90915550505050565b335f908152602081905260409020548111156102f15760405162461bcd60e51b815260206004820152600760248201526662616c616e636560c81b604482015260640161018b565b335f908152602081905260408120805483929061030f90849061041c565b90915550506001600160a01b0382165f90815260208190526040812080548392906102a0908490610435565b80356001600160a01b0381168114610351575f80fd5b919050565b5f8060408385031215610367575f80fd5b6103708361033b565b946020939093013593505050565b5f805f60608486031215610390575f80fd5b6103998461033b565b92506103a76020850161033b565b9150604084013590509250925092565b5f602082840312156103c7575f80fd5b6103d08261033b565b9392505050565b5f80604083850312156103e8575f80fd5b6103f18361033b565b91506103ff6020840161033b565b90509250929050565b634e487b7160e01b5f52601160045260245ffd5b8181038181111561042f5761042f610408565b92915050565b8082018082111561042f5761042f61040856fea2646970667358221220e2a75b61006e17af7a0a067f7366566eef6252c5ee0e78bb4f5ec868287eb65c64736f6c63430008180033";

struct AnvilGuard {
    child: Child,
    rpc_url: String,
    proxy_stop: Arc<AtomicBool>,
    proxy_thread: Option<thread::JoinHandle<()>>,
}

impl Drop for AnvilGuard {
    fn drop(&mut self) {
        self.proxy_stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.proxy_thread.take() {
            let _ = handle.join();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Anvil 1.11 leaves `safe`/`finalized` pinned at genesis. `EvmAdapter` reads
/// those tags for Arbitrum Sepolia finality, so this loopback proxy rewrites
/// them to `latest` while forwarding every other JSON-RPC call to Anvil.
fn rewrite_finality_tags(body: &str) -> String {
    if body.contains("\"method\":\"eth_getBlockByNumber\"")
        || body.contains("\"method\":\"eth_call\"")
        || body.contains("\"method\":\"eth_getCode\"")
    {
        body.replace("\"safe\"", "\"latest\"")
            .replace("\"finalized\"", "\"latest\"")
    } else {
        body.to_string()
    }
}

fn spawn_finality_proxy(anvil_port: u16) -> (String, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind finality proxy");
    let proxy_port = listener.local_addr().expect("proxy addr").port();
    listener.set_nonblocking(true).expect("proxy nonblocking");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();
    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut client, _)) => {
                    let _ = client.set_nonblocking(false);
                    let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut data = Vec::new();
                    let mut buf = [0u8; 8192];
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while Instant::now() < deadline {
                        match client.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                data.extend_from_slice(&buf[..n]);
                                if let Some(hdr_end) =
                                    data.windows(4).position(|w| w == b"\r\n\r\n")
                                {
                                    let hdrs = String::from_utf8_lossy(&data[..hdr_end]);
                                    let content_len = hdrs
                                        .lines()
                                        .find_map(|l| {
                                            let (k, v) = l.split_once(':')?;
                                            k.trim()
                                                .eq_ignore_ascii_case("content-length")
                                                .then(|| v.trim().parse::<usize>().ok())?
                                        })
                                        .unwrap_or(0);
                                    if data.len() >= hdr_end + 4 + content_len {
                                        break;
                                    }
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let req = String::from_utf8_lossy(&data);
                    let (headers, body) = req.split_once("\r\n\r\n").unwrap_or((&req, ""));
                    let rewritten = rewrite_finality_tags(body);
                    let mut outbound = String::new();
                    for (i, line) in headers.lines().enumerate() {
                        if i == 0 {
                            outbound.push_str(line);
                            outbound.push_str("\r\n");
                            continue;
                        }
                        if line.to_ascii_lowercase().starts_with("content-length:") {
                            outbound.push_str(&format!("Content-Length: {}\r\n", rewritten.len()));
                        } else if line.to_ascii_lowercase().starts_with("host:") {
                            outbound.push_str(&format!("Host: 127.0.0.1:{anvil_port}\r\n"));
                        } else {
                            outbound.push_str(line);
                            outbound.push_str("\r\n");
                        }
                    }
                    outbound.push_str("\r\n");
                    outbound.push_str(&rewritten);
                    if let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", anvil_port)) {
                        let _ = upstream.set_read_timeout(Some(Duration::from_secs(5)));
                        if upstream.write_all(outbound.as_bytes()).is_ok() {
                            let mut resp = Vec::new();
                            let _ = upstream.read_to_end(&mut resp);
                            let _ = client.write_all(&resp);
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });
    (format!("http://127.0.0.1:{proxy_port}"), stop, handle)
}

fn find_named_bin(name: &str) -> Option<PathBuf> {
    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
            #[cfg(windows)]
            {
                let exe = dir.join(format!("{name}.exe"));
                if exe.is_file() {
                    return Some(exe);
                }
            }
        }
    }
    let home = env::var_os("HOME").or_else(|| env::var_os("USERPROFILE"))?;
    let candidate = PathBuf::from(home).join(".foundry").join("bin").join(name);
    if candidate.is_file() {
        return Some(candidate);
    }
    #[cfg(windows)]
    {
        let exe = candidate.with_extension("exe");
        if exe.is_file() {
            return Some(exe);
        }
    }
    None
}

fn contracts_evm_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../contracts/evm")
}

fn json_string_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if after.starts_with("null") {
        return None;
    }
    if !after.starts_with('"') {
        return None;
    }
    let inner = &after[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

fn ephemeral_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

fn spawn_anvil(anvil: &Path) -> AnvilGuard {
    let port = ephemeral_port();
    let child = Command::new(anvil)
        .args([
            "--chain-id",
            "421614",
            "--port",
            &port.to_string(),
            "--host",
            "127.0.0.1",
            "--silent",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", anvil.display()));
    let anvil_url = format!("http://127.0.0.1:{port}");
    let rpc = EvmRpcClient::new(anvil_url);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match rpc.eth_chain_id() {
            Ok(id) => {
                assert_eq!(id, CHAIN_ID, "anvil chain id");
                break;
            }
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("anvil did not become ready on port {port}: {e}"),
        }
    }
    let (rpc_url, proxy_stop, proxy_thread) = spawn_finality_proxy(port);
    println!(
        "[ANVIL-REHEARSAL] anvil=http://127.0.0.1:{port} proxy={rpc_url} (safe/finalized -> latest)"
    );
    AnvilGuard {
        child,
        rpc_url,
        proxy_stop,
        proxy_thread: Some(proxy_thread),
    }
}

fn wait_receipt(rpc: &EvmRpcClient, tx_hash: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match rpc.eth_get_transaction_receipt_status(tx_hash) {
            Ok(Some((_, true))) => {
                let clean = tx_hash.strip_prefix("0x").unwrap_or(tx_hash);
                let params = format!(r#"["0x{}"]"#, clean.to_ascii_lowercase());
                return rpc
                    .call_raw("eth_getTransactionReceipt", &params)
                    .unwrap_or_else(|e| panic!("receipt body for {tx_hash}: {e}"));
            }
            Ok(Some((_, false))) => panic!("transaction {tx_hash} reverted"),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Ok(None) => panic!("transaction {tx_hash} not mined"),
            Err(e) if Instant::now() < deadline => {
                let _ = e;
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("receipt for {tx_hash}: {e}"),
        }
    }
}

fn send_unlocked(
    rpc: &EvmRpcClient,
    from: &[u8; 20],
    to: Option<&[u8; 20]>,
    data_hex: &str,
    gas: u64,
) -> String {
    let data = if data_hex.starts_with("0x") {
        data_hex.to_string()
    } else {
        format!("0x{data_hex}")
    };
    let params = match to {
        Some(addr) => format!(
            r#"[{{"from":"0x{}","to":"0x{}","data":"{data}","gas":"0x{gas:x}"}}]"#,
            hex::encode(from),
            hex::encode(addr)
        ),
        None => format!(
            r#"[{{"from":"0x{}","data":"{data}","gas":"0x{gas:x}"}}]"#,
            hex::encode(from)
        ),
    };
    let resp = rpc
        .call_raw("eth_sendTransaction", &params)
        .unwrap_or_else(|e| panic!("eth_sendTransaction failed: {e}"));
    json_string_field(&resp, "result").unwrap_or_else(|| panic!("missing tx hash: {resp}"))
}

fn artifact_bytecode(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let key = "\"bytecode\"";
    let idx = text.find(key)?;
    let after = &text[idx + key.len()..];
    let obj = after.find("\"object\"")?;
    json_string_field(&after[obj..], "object")
}

fn load_creation_bytecode() -> (String, String) {
    let dir = contracts_evm_dir();
    if let Some(forge) = find_named_bin("forge") {
        let status = Command::new(&forge)
            .args(["build", "--silent"])
            .current_dir(&dir)
            .status();
        if matches!(status, Ok(s) if s.success()) {
            let escrow = artifact_bytecode(
                &dir.join("out/MastercoinXmrEvmSwap.sol/MastercoinXmrEvmSwap.json"),
            );
            let usdt = artifact_bytecode(&dir.join("out/Mocks.sol/MockNoReturnUSDT.json"));
            if let (Some(e), Some(u)) = (escrow, usdt) {
                return (e, u);
            }
        }
    }
    (
        EMBEDDED_ESCROW_CREATION.to_string(),
        EMBEDDED_USDT_CREATION.to_string(),
    )
}

fn decode_sk(hex_sk: &str) -> Scalar {
    let bytes: [u8; 32] = hex::decode(hex_sk)
        .expect("hex sk")
        .try_into()
        .expect("32-byte sk");
    Scalar::from_be_bytes_exact(&bytes).expect("canonical sk")
}

fn mint_calldata(to: &[u8; 20], amount: u128) -> String {
    let mut data = abi_selector("mint(address,uint256)").to_vec();
    data.extend_from_slice(&[0u8; 12]);
    data.extend_from_slice(to);
    data.extend_from_slice(&[0u8; 16]);
    data.extend_from_slice(&amount.to_be_bytes());
    hex::encode(&data)
}

fn allowance_of(
    rpc: &EvmRpcClient,
    token: &[u8; 20],
    owner: &[u8; 20],
    spender: &[u8; 20],
) -> u128 {
    let raw = rpc
        .eth_call(token, &abi_encode_erc20_allowance(owner, spender), "latest")
        .expect("allowance");
    let mut buf = [0u8; 16];
    buf.copy_from_slice(&raw[raw.len().saturating_sub(16)..]);
    u128::from_be_bytes(buf)
}

fn prove_and_verify_share(
    adapter: &EvmAdapter,
    params: &EvmLockParams,
    role: &[u8],
    secret: &mastercoin_swap::dleq::AdaptorSecret,
    secp: &[u8; 33],
    ed: &[u8; 32],
) {
    let ctx = adapter.dleq_domain_context(params, role);
    let (p_secp, p_ed, proof) =
        prove_cross_curve_dleq(secret, &ctx, DEFAULT_DLEQ_ROUNDS).expect("prove DLEQ");
    assert_eq!(&p_secp, secp);
    assert_eq!(&p_ed, ed);
    assert_eq!(proof.rounds, 128);
    assert!(
        verify_cross_curve_dleq(secp, ed, &proof, &ctx),
        "128-round Mastercoin:CrossCurveDLEQ:v2 proof must verify"
    );
}

fn s_lock_bytes(sa_ed: &[u8; 32], sb_ed: &[u8; 32]) -> [u8; 32] {
    let a = ed_bytes_to_point(sa_ed).expect("S_a_ed");
    let b = ed_bytes_to_point(sb_ed).expect("S_b_ed");
    ed_point_to_bytes(ed_add(a, b))
}

fn make_params(
    escrow: [u8; 20],
    asset: [u8; 20],
    amount: u128,
    alice: [u8; 20],
    bob: [u8; 20],
    claim: [u8; 20],
    refund: [u8; 20],
    t0: u64,
    t1: u64,
    quote: &[u8],
) -> EvmLockParams {
    EvmLockParams {
        chain_id: CHAIN_ID,
        escrow,
        asset,
        amount_atomic: amount,
        monero_network: MoneroNetwork::Stagenet,
        xmr_amount_piconero: 50_000_000_000,
        depositor: alice,
        recipient: bob,
        claim_commitment: claim,
        refund_commitment: refund,
        t0,
        t1,
        quote_nonce: sha256(quote),
    }
}

#[test]
fn evm_anvil_usdt_xmr_claim_and_refund_rehearsal() {
    let Some(anvil_bin) = find_named_bin("anvil") else {
        eprintln!(
            "SKIP: anvil not found on PATH or ~/.foundry/bin/anvil. \
             This local USDT/XMR rehearsal needs Foundry Anvil and never talks to a public RPC."
        );
        return;
    };

    let anvil = spawn_anvil(&anvil_bin);
    let rpc = EvmRpcClient::new(anvil.rpc_url.clone());
    let (escrow_creation, usdt_creation) = load_creation_bytecode();

    let alice_sk = decode_sk(ALICE_SK_HEX);
    let bob_sk = decode_sk(BOB_SK_HEX);
    let alice_addr = commitment_from_secp_point(mul_g_ct(alice_sk)).unwrap();
    let bob_addr = commitment_from_secp_point(mul_g_ct(bob_sk)).unwrap();

    let deploy_usdt = send_unlocked(&rpc, &alice_addr, None, &usdt_creation, 3_000_000);
    let usdt_receipt = wait_receipt(&rpc, &deploy_usdt);
    let usdt_hex = json_string_field(&usdt_receipt, "contractAddress").expect("usdt address");
    let usdt = parse_eth_address(&usdt_hex).expect("parse usdt");
    println!("[ANVIL-REHEARSAL] deploy MockNoReturnUSDT tx={deploy_usdt} addr={usdt_hex}");

    let deploy_escrow = send_unlocked(&rpc, &alice_addr, None, &escrow_creation, 5_000_000);
    let escrow_receipt = wait_receipt(&rpc, &deploy_escrow);
    let escrow_hex = json_string_field(&escrow_receipt, "contractAddress").expect("escrow address");
    let escrow = parse_eth_address(&escrow_hex).expect("parse escrow");
    println!("[ANVIL-REHEARSAL] deploy MastercoinXmrEvmSwap tx={deploy_escrow} addr={escrow_hex}");

    let mint_tx = send_unlocked(
        &rpc,
        &alice_addr,
        Some(&usdt),
        &mint_calldata(&alice_addr, MINT_AMOUNT),
        200_000,
    );
    wait_receipt(&rpc, &mint_tx);
    println!("[ANVIL-REHEARSAL] mint MockNoReturnUSDT tx={mint_tx}");

    let stale_tx = send_unlocked(
        &rpc,
        &alice_addr,
        Some(&usdt),
        &hex::encode(&abi_encode_erc20_approve(&escrow, STALE_ALLOWANCE)),
        100_000,
    );
    wait_receipt(&rpc, &stale_tx);
    println!("[ANVIL-REHEARSAL] stale approve(1) tx={stale_tx}");
    assert_eq!(
        allowance_of(&rpc, &usdt, &alice_addr, &escrow),
        STALE_ALLOWANCE,
        "pre-seeded stale allowance"
    );

    let alice = EvmAdapter::new(CHAIN_ID, anvil.rpc_url.clone(), escrow)
        .unwrap()
        .with_signer_sk(alice_sk)
        .with_gas_limit(500_000);
    let bob = EvmAdapter::new(CHAIN_ID, anvil.rpc_url.clone(), escrow)
        .unwrap()
        .with_signer_sk(bob_sk)
        .with_gas_limit(500_000);

    let latest = rpc.eth_get_block_by_tag("latest").expect("latest");
    let chain = chain_by_id(CHAIN_ID).unwrap();
    let (t0, t1) = timelocks_for(chain, latest.timestamp);

    // ----- Swap 1: happy-path claim -----
    let (secret_a, sa_secp, sa_ed) = generate_adaptor_secret();
    let (secret_b, sb_secp, sb_ed) = generate_adaptor_secret();
    let sa_be = secret_a.to_be_bytes();
    let sb_be = secret_b.to_be_bytes();
    let refund_commitment =
        commitment_from_secp_point(mul_g_ct(secret_a.to_secp_scalar())).unwrap();
    let claim_commitment = commitment_from_secp_point(mul_g_ct(secret_b.to_secp_scalar())).unwrap();
    let params = make_params(
        escrow,
        usdt,
        SWAP1_AMOUNT,
        alice_addr,
        bob_addr,
        claim_commitment,
        refund_commitment,
        t0,
        t1,
        b"anvil-usdt-xmr-swap1-claim",
    );
    prove_and_verify_share(&alice, &params, b"depositor", &secret_a, &sa_secp, &sa_ed);
    prove_and_verify_share(&bob, &params, b"recipient", &secret_b, &sb_secp, &sb_ed);
    let s_lock = s_lock_bytes(&sa_ed, &sb_ed);

    let (approval_txs, handle, _) = alice
        .fund_erc20_lock_with_approve(&params)
        .expect("swap1 fund_erc20_lock_with_approve");
    assert_eq!(
        approval_txs.len(),
        2,
        "stale allowance 1 must force approve(0) then approve(amount)"
    );
    for (i, tx) in approval_txs.iter().enumerate() {
        wait_receipt(&rpc, tx);
        println!("[ANVIL-REHEARSAL] swap1 approve[{i}] tx={tx}");
    }
    wait_receipt(&rpc, &handle.lock_tx_hash);
    println!(
        "[ANVIL-REHEARSAL] swap1 lock tx={} swap_id=0x{} nonce={}",
        handle.lock_tx_hash,
        hex::encode(&handle.swap_id),
        handle.nonce
    );

    let ready = alice
        .verify_lock_funded_for_ready(
            &params,
            &handle,
            mul_g_ct(secret_b.to_secp_scalar()),
            mul_g_ct(secret_a.to_secp_scalar()),
            300,
            None,
        )
        .expect("swap1 verify funded lock for setReady");
    assert_eq!(ready.amount_atomic(), SWAP1_AMOUNT);

    let ready_tx = alice
        .signal_xmr_locked_ready(&ready, &params, &handle)
        .expect("swap1 setReady")
        .expect("setReady tx hash");
    wait_receipt(&rpc, &ready_tx);
    println!("[ANVIL-REHEARSAL] swap1 setReady tx={ready_tx}");

    let verified = bob
        .verify_lock_finalized(
            &params,
            &handle,
            Some(&sa_secp),
            &sa_ed,
            Some(&sb_secp),
            &sb_ed,
        )
        .expect("swap1 verify_lock_finalized");
    assert_eq!(verified.amount_atomic(), SWAP1_AMOUNT);

    let claim_tx = bob
        .claim_with_secret_s_b(&verified, &params, &handle, &sb_be, None)
        .expect("swap1 claim");
    wait_receipt(&rpc, &claim_tx);
    println!("[ANVIL-REHEARSAL] swap1 claim tx={claim_tx}");

    assert_eq!(
        bob.query_erc20_balance(&usdt, &bob_addr)
            .expect("bob balance"),
        SWAP1_AMOUNT,
        "MockNoReturnUSDT.balanceOf(bob) after claim"
    );

    let status = alice
        .inspect_settlement(&params, &handle)
        .expect("swap1 inspect claimed");
    let CounterpartySettlementStatus::Claimed {
        revealed_s_b_be, ..
    } = status
    else {
        panic!("expected Claimed, got {status:?}");
    };
    assert_eq!(revealed_s_b_be, sb_be);
    let combined = combine_monero_spend_keys_from_shares_be(&sa_be, &revealed_s_b_be)
        .expect("reconstruct spend key from s_a + recovered s_b");
    assert_eq!(
        monero_public_from_secret_le(&combined),
        s_lock,
        "combined spend key must match S_lock = S_a_ed + S_b_ed"
    );
    println!(
        "[ANVIL-REHEARSAL] swap1 recovered s_b and reconstructed S_lock={}",
        hex::encode(&s_lock)
    );

    // ----- Swap 2: early-abort refund -----
    let alice_before = alice
        .query_erc20_balance(&usdt, &alice_addr)
        .expect("alice balance before swap2");
    let stale2 = send_unlocked(
        &rpc,
        &alice_addr,
        Some(&usdt),
        &hex::encode(&abi_encode_erc20_approve(&escrow, STALE_ALLOWANCE)),
        100_000,
    );
    wait_receipt(&rpc, &stale2);
    println!("[ANVIL-REHEARSAL] swap2 stale approve(1) tx={stale2}");

    let (secret_a2, sa_secp2, sa_ed2) = generate_adaptor_secret();
    let (secret_b2, sb_secp2, sb_ed2) = generate_adaptor_secret();
    let sa_be2 = secret_a2.to_be_bytes();
    let sb_be2 = secret_b2.to_be_bytes();
    let refund_commitment2 =
        commitment_from_secp_point(mul_g_ct(secret_a2.to_secp_scalar())).unwrap();
    let claim_commitment2 =
        commitment_from_secp_point(mul_g_ct(secret_b2.to_secp_scalar())).unwrap();
    let latest2 = rpc.eth_get_block_by_tag("latest").expect("latest2");
    let (t0b, t1b) = timelocks_for(chain, latest2.timestamp);
    let params2 = make_params(
        escrow,
        usdt,
        SWAP2_AMOUNT,
        alice_addr,
        bob_addr,
        claim_commitment2,
        refund_commitment2,
        t0b,
        t1b,
        b"anvil-usdt-xmr-swap2-refund",
    );
    prove_and_verify_share(
        &alice,
        &params2,
        b"depositor",
        &secret_a2,
        &sa_secp2,
        &sa_ed2,
    );
    prove_and_verify_share(&bob, &params2, b"recipient", &secret_b2, &sb_secp2, &sb_ed2);
    let s_lock2 = s_lock_bytes(&sa_ed2, &sb_ed2);

    let (approval_txs2, handle2, _) = alice
        .fund_erc20_lock_with_approve(&params2)
        .expect("swap2 fund_erc20_lock_with_approve");
    assert_eq!(approval_txs2.len(), 2, "swap2 stale allowance must reset");
    for (i, tx) in approval_txs2.iter().enumerate() {
        wait_receipt(&rpc, tx);
        println!("[ANVIL-REHEARSAL] swap2 approve[{i}] tx={tx}");
    }
    wait_receipt(&rpc, &handle2.lock_tx_hash);
    println!(
        "[ANVIL-REHEARSAL] swap2 lock tx={} swap_id=0x{} nonce={}",
        handle2.lock_tx_hash,
        hex::encode(&handle2.swap_id),
        handle2.nonce
    );

    let refund_ready = alice
        .verify_refund_ready(&params2, &handle2)
        .expect("swap2 verify_refund_ready");
    let refund_tx = alice
        .refund_with_secret_s_a(&refund_ready, &params2, &handle2, &sa_be2, None)
        .expect("swap2 refund before t0");
    wait_receipt(&rpc, &refund_tx);
    println!("[ANVIL-REHEARSAL] swap2 refund tx={refund_tx}");

    let alice_after = alice
        .query_erc20_balance(&usdt, &alice_addr)
        .expect("alice balance after refund");
    assert_eq!(
        alice_after, alice_before,
        "Alice USDT restored after early refund"
    );

    let refund_status = bob
        .inspect_settlement(&params2, &handle2)
        .expect("swap2 inspect refunded");
    let CounterpartySettlementStatus::Refunded {
        revealed_s_a_be, ..
    } = refund_status
    else {
        panic!("expected Refunded, got {refund_status:?}");
    };
    assert_eq!(revealed_s_a_be, sa_be2);
    let combined2 = combine_monero_spend_keys_from_shares_be(&revealed_s_a_be, &sb_be2)
        .expect("reconstruct spend key from recovered s_a + s_b");
    assert_eq!(
        monero_public_from_secret_le(&combined2),
        s_lock2,
        "(s_a + s_b) mod L_ed must match S_lock"
    );
    println!(
        "[ANVIL-REHEARSAL] swap2 recovered s_a and reconstructed S_lock={}",
        hex::encode(&s_lock2)
    );
    println!("[ANVIL-REHEARSAL] claim and refund paths PASS");
}
