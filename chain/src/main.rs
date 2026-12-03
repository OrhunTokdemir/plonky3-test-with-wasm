//! voter-chain: store a recursive aggregate voting proof on Ethereum with SSTORE2.
//!
//! The proof (`proofs/results/<folder>/final.bin`, ~340 KB) is split into code-only data
//! contracts of ≤ 24,575 bytes each, then indexed by `ProofRegistry` under its receipt root.
//! The registry reassembles the chunks on-chain and checks size + keccak256 at registration.
//!
//! ```text
//! voter-chain deploy-registry
//! voter-chain upload  --registry <addr> --proof ../proofs/results/<folder>/final.bin [--statement s.json]
//! voter-chain fetch   --registry <addr> --root <hex> --out proof.bin
//! voter-chain info    --registry <addr> --root <hex>
//! ```
//!
//! `RPC_URL` (default local anvil) and `PRIVATE_KEY` are read from the environment or flags.
//! Without `PRIVATE_KEY` the well-known anvil dev key is used, but only on chain id 31337.

mod sstore2;

use std::path::{Path, PathBuf};

use alloy::network::{EthereumWallet, TransactionBuilder};
use alloy::primitives::utils::{format_ether, format_units};
use alloy::primitives::{Address, B256, Bytes, U256, keccak256};
use alloy::providers::{DynProvider, Provider, ProviderBuilder};
use alloy::rpc::types::{TransactionReceipt, TransactionRequest};
use alloy::signers::local::PrivateKeySigner;
use alloy::sol;
use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};

sol!(
    #[sol(rpc)]
    ProofRegistry,
    "out/ProofRegistry.sol/ProofRegistry.json"
);

/// BabyBear modulus: every statement limb must be canonical.
const BABYBEAR_P: u32 = 2_013_265_921;
const STATEMENT_LEN: usize = 45;
/// `agg_pv::FINAL + agg_pv::ACC`: the receipt commitment.
const RECEIPT_ROOT_AT: usize = 36;
/// `agg_pv::FINAL`: the final state (root at +2, election id at +10, tally at +11).
const FINAL_AT: usize = 22;
const ANVIL_CHAIN_ID: u64 = 31337;
/// Anvil / Hardhat default account #0. Public knowledge; only ever used on chain 31337.
const ANVIL_KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

#[derive(Parser)]
#[command(version, about = "Store aggregate voting proofs on Ethereum via SSTORE2")]
struct Cli {
    /// JSON-RPC endpoint (anvil, Sepolia, ...).
    #[arg(long, env = "RPC_URL", default_value = "http://127.0.0.1:8545", global = true)]
    rpc_url: String,
    /// Hex private key of the paying account. Optional on anvil (chain 31337).
    #[arg(long, env = "PRIVATE_KEY", hide_env_values = true, global = true)]
    private_key: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Deploy a new ProofRegistry and print its address.
    DeployRegistry,
    /// Upload a proof: deploy chunk contracts (resumable) and register them.
    Upload {
        #[arg(long)]
        registry: Address,
        /// Aggregate proof file: ../proofs/results/<folder>/final.bin (or an older
        /// ../proofs/aggregate-<receipt_root>.bin)
        #[arg(long)]
        proof: PathBuf,
        /// Receipt root (64 hex chars). Defaults to the statement next to the proof
        /// (`final.json` beside `final.bin`), else the hex in an `aggregate-<root>.bin` name.
        #[arg(long)]
        root: Option<String>,
        /// JSON with the 45-u32 statement: either a bare array or the aggregator response
        /// (an object with a `statement` field).
        #[arg(long)]
        statement: Option<PathBuf>,
        /// Chunk transactions sent per wave before waiting for receipts.
        #[arg(long, default_value_t = 5)]
        parallel: usize,
        /// Where resume state (deployed chunk addresses) is kept.
        #[arg(long, default_value = "deployments")]
        state_dir: PathBuf,
        /// Only estimate gas and cost; send nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Download a stored proof straight from the chunk contracts' code.
    Fetch {
        #[arg(long)]
        registry: Address,
        #[arg(long)]
        root: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Print registry metadata and the statement for a receipt root.
    Info {
        #[arg(long)]
        registry: Address,
        #[arg(long)]
        root: String,
    },
}

/// Resume state for one upload, keyed by chain and receipt root.
#[derive(Serialize, Deserialize)]
struct UploadState {
    chain_id: u64,
    root: B256,
    proof_keccak: B256,
    chunks: Vec<Option<Address>>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let reader = ProviderBuilder::new()
        .connect_http(cli.rpc_url.parse().context("bad RPC URL")?)
        .erased();
    let chain_id = reader.get_chain_id().await.context("RPC unreachable")?;
    eprintln!("chain id {chain_id} via {}", cli.rpc_url);

    match cli.cmd {
        Cmd::DeployRegistry => {
            let (provider, from) = writer(&cli.rpc_url, cli.private_key.as_deref(), chain_id)?;
            eprintln!("deploying ProofRegistry from {from}…");
            let reg = ProofRegistry::deploy(&provider).await?;
            println!("{}", reg.address());
        }
        Cmd::Upload { registry, proof, root, statement, parallel, state_dir, dry_run } => {
            let (provider, from) = writer(&cli.rpc_url, cli.private_key.as_deref(), chain_id)?;
            let opts = UploadOpts { registry, parallel: parallel.max(1), state_dir, dry_run };
            upload(&provider, from, chain_id, &proof, root.as_deref(), statement.as_deref(), opts)
                .await?;
        }
        Cmd::Fetch { registry, root, out } => {
            let root = parse_root(&root)?;
            let data = fetch(&reader, registry, root).await?;
            std::fs::write(&out, &data).with_context(|| format!("writing {}", out.display()))?;
            println!("wrote {} bytes to {}", data.len(), out.display());
        }
        Cmd::Info { registry, root } => info(&reader, registry, parse_root(&root)?).await?,
    }
    Ok(())
}

/// Signing provider. Falls back to the anvil dev key only on a local anvil chain.
fn writer(rpc: &str, key: Option<&str>, chain_id: u64) -> Result<(DynProvider, Address)> {
    let key = match key {
        Some(k) => k,
        None if chain_id == ANVIL_CHAIN_ID => ANVIL_KEY,
        None => bail!("PRIVATE_KEY is required on chain {chain_id}"),
    };
    let signer: PrivateKeySigner = key.trim().parse().context("invalid PRIVATE_KEY")?;
    let from = signer.address();
    let provider = ProviderBuilder::new()
        .wallet(EthereumWallet::from(signer))
        .connect_http(rpc.parse()?)
        .erased();
    Ok((provider, from))
}

struct UploadOpts {
    registry: Address,
    parallel: usize,
    state_dir: PathBuf,
    dry_run: bool,
}

async fn upload(
    provider: &DynProvider,
    from: Address,
    chain_id: u64,
    proof_path: &Path,
    root_arg: Option<&str>,
    statement_path: Option<&Path>,
    opts: UploadOpts,
) -> Result<()> {
    let data = std::fs::read(proof_path)
        .with_context(|| format!("reading {}", proof_path.display()))?;
    ensure!(!data.is_empty(), "proof file is empty");
    let size = u32::try_from(data.len()).context("proof larger than 4 GiB")?;
    let (root, statement) = root_and_statement(proof_path, root_arg, statement_path)?;
    if let Some(s) = &statement {
        ensure!(statement_root(s) == root, "statement receipt root does not match {root}");
    }
    let hash = keccak256(&data);
    let parts = sstore2::split(&data);
    println!("proof    {} ({size} bytes, {} chunks)", proof_path.display(), parts.len());
    println!("root     {root}");
    println!("keccak   {hash}");

    let reg = ProofRegistry::new(opts.registry, provider);
    if reg.isRegistered(root).call().await? {
        let e = reg.getEntry(root).call().await?;
        ensure!(e.dataHash == hash, "root already registered with different data ({})", e.dataHash);
        println!("already registered (same data); nothing to do");
        return Ok(());
    }

    if opts.dry_run {
        return estimate(provider, from, &parts).await;
    }

    // Resume: reuse chunk contracts recorded earlier whose code still matches.
    std::fs::create_dir_all(&opts.state_dir)?;
    let state_path = opts.state_dir.join(format!("{chain_id}-{}.json", hex::encode(root)));
    let mut state = load_state(&state_path, chain_id, root, hash, parts.len());
    for (i, part) in parts.iter().enumerate() {
        if let Some(addr) = state.chunks[i] {
            let code = provider.get_code_at(addr).await?;
            if code.as_ref() == sstore2::runtime(part).as_slice() {
                println!("chunk {i:>2} reused  {addr}");
            } else {
                state.chunks[i] = None;
            }
        }
    }

    let mut receipts: Vec<TransactionReceipt> = Vec::new();
    let todo: Vec<usize> = (0..parts.len()).filter(|&i| state.chunks[i].is_none()).collect();
    for wave in todo.chunks(opts.parallel) {
        // Explicit sequential nonces so a wave can be in flight at once.
        let base = provider.get_transaction_count(from).pending().await?;
        let mut pending = Vec::with_capacity(wave.len());
        for (k, &i) in wave.iter().enumerate() {
            let tx = TransactionRequest::default()
                .with_from(from)
                .with_nonce(base + k as u64)
                .with_deploy_code(Bytes::from(sstore2::initcode(parts[i])));
            pending.push((i, provider.send_transaction(tx).await?));
        }
        for (i, p) in pending {
            let r = p.get_receipt().await?;
            ensure!(r.status(), "chunk {i} deployment reverted (tx {})", r.transaction_hash);
            let addr = r.contract_address.ok_or_else(|| anyhow!("chunk {i}: no contract address"))?;
            println!("chunk {i:>2} deployed {addr}  gas {}", r.gas_used);
            state.chunks[i] = Some(addr);
            receipts.push(r);
        }
        save_state(&state_path, &state)?;
    }

    let chunks: Vec<Address> = state.chunks.iter().map(|c| c.expect("all deployed")).collect();
    let (stmt, has_stmt) = match statement {
        Some(s) => (s, true),
        None => ([0u32; STATEMENT_LEN], false),
    };
    println!("registering…");
    let r = reg
        .register(root, chunks, size, hash, stmt, has_stmt)
        .send()
        .await?
        .get_receipt()
        .await?;
    ensure!(r.status(), "register reverted (tx {})", r.transaction_hash);
    println!("register tx {}  gas {}", r.transaction_hash, r.gas_used);
    receipts.push(r);

    // Read back through the contract and compare with the file.
    let onchain = reg.read(root).call().await?;
    ensure!(onchain.as_ref() == data.as_slice(), "read-back differs from the proof file");
    println!("read-back OK: on-chain bytes match the file");

    let gas: u64 = receipts.iter().map(|r| r.gas_used).sum();
    let wei: U256 = receipts
        .iter()
        .map(|r| U256::from(r.gas_used) * U256::from(r.effective_gas_price))
        .sum();
    println!("total gas {gas} over {} txs, cost {} ETH", receipts.len(), format_ether(wei));
    Ok(())
}

/// Dry run: estimate every chunk deployment plus a rough figure for `register`.
async fn estimate(provider: &DynProvider, from: Address, parts: &[&[u8]]) -> Result<()> {
    let mut gas = 0u64;
    for part in parts {
        let tx = TransactionRequest::default()
            .with_from(from)
            .with_deploy_code(Bytes::from(sstore2::initcode(part)));
        gas += provider.estimate_gas(tx).await?;
    }
    // Registration reassembles + hashes on-chain and stores ~20 slots; measured ~0.93-1.0M on anvil.
    let register = 1_200_000u64;
    let price = provider.get_gas_price().await?;
    let total = gas + register;
    println!("chunks   {gas} gas ({} txs)", parts.len());
    println!("register ~{register} gas (upper bound)");
    println!(
        "total    ~{total} gas at {} gwei ≈ {} ETH",
        format_units(price, "gwei")?,
        format_ether(U256::from(total) * U256::from(price))
    );
    Ok(())
}

/// Reassemble a proof directly from chunk code (`eth_getCode`), independent of `read()`.
async fn fetch(provider: &DynProvider, registry: Address, root: B256) -> Result<Vec<u8>> {
    let e = ProofRegistry::new(registry, provider).getEntry(root).call().await?;
    let mut data = Vec::with_capacity(e.size as usize);
    for (i, addr) in e.chunks.iter().enumerate() {
        let code = provider.get_code_at(*addr).await?;
        data.extend_from_slice(sstore2::decode(&code).with_context(|| format!("chunk {i}"))?);
    }
    ensure!(data.len() == e.size as usize, "size {} != registered {}", data.len(), e.size);
    ensure!(keccak256(&data) == e.dataHash, "keccak mismatch");
    Ok(data)
}

async fn info(provider: &DynProvider, registry: Address, root: B256) -> Result<()> {
    let e = ProofRegistry::new(registry, provider).getEntry(root).call().await?;
    println!("root        {root}");
    println!("submitter   {}", e.submitter);
    println!("stored at   {} (unix)", e.storedAt);
    println!("size        {} bytes in {} chunks", e.size, e.chunks.len());
    println!("keccak      {}", e.dataHash);
    for (i, c) in e.chunks.iter().enumerate() {
        println!("  chunk {i:>2} {c}");
    }
    if e.hasStatement {
        let s = &e.statement;
        let hex8 = |at: usize| s[at..at + 8].iter().map(|x| format!("{x:08x}")).collect::<String>();
        println!("eligibility {}", hex8(FINAL_AT + 2));
        println!("election id {}", s[FINAL_AT + 10]);
        println!("receipts    {}", hex8(RECEIPT_ROOT_AT));
        println!("tally       {:?}", &s[FINAL_AT + 11..FINAL_AT + 14]);
        println!("ballots     {}", s[STATEMENT_LEN - 1]);
    } else {
        println!("statement   (none)");
    }
    Ok(())
}

fn parse_root(s: &str) -> Result<B256> {
    let s = s.trim().trim_start_matches("0x");
    ensure!(s.len() == 64, "receipt root must be 64 hex chars");
    let root: B256 = s.parse().context("receipt root is not hex")?;
    // 8 big-endian BabyBear limbs: each must be canonical.
    for limb in root.chunks(4) {
        let v = u32::from_be_bytes(limb.try_into().unwrap());
        ensure!(v < BABYBEAR_P, "receipt root limb {v:#010x} is not a canonical BabyBear element");
    }
    ensure!(root != B256::ZERO, "receipt root is zero");
    Ok(root)
}

/// The receipt root and statement for a proof file: `--root`, else the statement (given, or
/// `final.json` beside `final.bin`), else the hex in an `aggregate-<root>.bin` file name.
fn root_and_statement(
    proof_path: &Path,
    root_arg: Option<&str>,
    statement_path: Option<&Path>,
) -> Result<(B256, Option<[u32; STATEMENT_LEN]>)> {
    let beside = proof_path.with_extension("json");
    let statement_path = statement_path.map(Path::to_path_buf).or_else(|| beside.exists().then_some(beside));
    let statement = statement_path.as_deref().map(load_statement).transpose()?;
    let root = match (root_arg, &statement) {
        (Some(r), _) => parse_root(r)?,
        (None, Some(s)) => statement_root(s),
        (None, None) => root_from_filename(proof_path)?,
    };
    Ok((root, statement))
}

fn root_from_filename(path: &Path) -> Result<B256> {
    let name = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
    let hex = name
        .strip_prefix("aggregate-")
        .ok_or_else(|| anyhow!("no statement next to the proof (final.json) and the file name is not aggregate-<root>.bin; pass --root"))?;
    parse_root(hex)
}

fn load_statement(path: &Path) -> Result<[u32; STATEMENT_LEN]> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let v: serde_json::Value = serde_json::from_str(&text).context("statement is not JSON")?;
    let arr = v.get("statement").unwrap_or(&v).as_array().ok_or_else(|| {
        anyhow!("statement JSON must be an array or an object with a `statement` array")
    })?;
    ensure!(arr.len() == STATEMENT_LEN, "statement must have {STATEMENT_LEN} entries, got {}", arr.len());
    let mut out = [0u32; STATEMENT_LEN];
    for (i, x) in arr.iter().enumerate() {
        let n = x.as_u64().ok_or_else(|| anyhow!("statement[{i}] is not an unsigned integer"))?;
        ensure!(n < BABYBEAR_P as u64, "statement[{i}] = {n} is not canonical (>= BabyBear p)");
        out[i] = n as u32;
    }
    Ok(out)
}

/// statement[36..44] packed big-endian, matching `ProofRegistry.statementRoot`.
fn statement_root(s: &[u32; STATEMENT_LEN]) -> B256 {
    let mut b = [0u8; 32];
    for (i, limb) in s[RECEIPT_ROOT_AT..RECEIPT_ROOT_AT + 8].iter().enumerate() {
        b[4 * i..4 * i + 4].copy_from_slice(&limb.to_be_bytes());
    }
    B256::from(b)
}

fn load_state(path: &Path, chain_id: u64, root: B256, hash: B256, n: usize) -> UploadState {
    let fresh = UploadState { chain_id, root, proof_keccak: hash, chunks: vec![None; n] };
    match std::fs::read(path).ok().and_then(|b| serde_json::from_slice::<UploadState>(&b).ok()) {
        Some(s) if s.chain_id == chain_id && s.root == root && s.proof_keccak == hash && s.chunks.len() == n => s,
        _ => fresh,
    }
}

fn save_state(path: &Path, state: &UploadState) -> Result<()> {
    std::fs::write(path, serde_json::to_vec_pretty(state)?)
        .with_context(|| format!("writing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "17acfb1d10c835bb1b8b005e618e066f5b0792b64526674b1a36561f7400f697";

    #[test]
    fn root_from_aggregate_filename() {
        let p = PathBuf::from(format!("../proofs/aggregate-{HEX}.bin"));
        assert_eq!(root_from_filename(&p).unwrap(), parse_root(HEX).unwrap());
        assert!(root_from_filename(Path::new("proof.bin")).is_err());
    }

    #[test]
    fn root_from_final_json_beside_final_bin() {
        let dir = std::env::temp_dir().join(format!("voter-chain-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut st = [0u32; STATEMENT_LEN];
        for (i, x) in st.iter_mut().enumerate() {
            *x = i as u32 + 1;
        }
        std::fs::write(dir.join("final.bin"), b"proof").unwrap();
        std::fs::write(dir.join("final.json"), serde_json::to_vec(&st.to_vec()).unwrap()).unwrap();
        let (root, statement) = root_and_statement(&dir.join("final.bin"), None, None).unwrap();
        assert_eq!(root, statement_root(&st));
        assert_eq!(statement, Some(st));
        // Without final.json and without an aggregate-<root> name there is no root.
        std::fs::remove_file(dir.join("final.json")).unwrap();
        assert!(root_and_statement(&dir.join("final.bin"), None, None).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn root_rejects_bad_input() {
        assert!(parse_root("abc").is_err());
        assert!(parse_root(&"0".repeat(64)).is_err());
        // 0x78000001 == p: not canonical.
        assert!(parse_root(&format!("78000001{}", &HEX[8..])).is_err());
    }

    #[test]
    fn statement_root_matches_limbs() {
        let root = parse_root(HEX).unwrap();
        let mut s = [0u32; STATEMENT_LEN];
        for (i, limb) in root.chunks(4).enumerate() {
            s[RECEIPT_ROOT_AT + i] = u32::from_be_bytes(limb.try_into().unwrap());
        }
        assert_eq!(statement_root(&s), root);
    }

    #[test]
    fn statement_json_forms() {
        let dir = std::env::temp_dir();
        let arr: Vec<u32> = (0..STATEMENT_LEN as u32).collect();
        let a = dir.join("voter_chain_stmt_a.json");
        std::fs::write(&a, serde_json::to_string(&arr).unwrap()).unwrap();
        assert_eq!(load_statement(&a).unwrap()[44], 44);
        let b = dir.join("voter_chain_stmt_b.json");
        std::fs::write(&b, serde_json::json!({ "ok": true, "statement": arr }).to_string()).unwrap();
        assert_eq!(load_statement(&b).unwrap()[5], 5);
        let c = dir.join("voter_chain_stmt_c.json");
        std::fs::write(&c, format!("[{}]", vec![BABYBEAR_P.to_string(); STATEMENT_LEN].join(","))).unwrap();
        assert!(load_statement(&c).is_err());
    }
}
