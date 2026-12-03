# chain: aggregate proofs on Ethereum (SSTORE2)

Stores a recursive aggregate proof (`../proofs/results/<folder>/final.bin`, ~340 KB) on Ethereum
permanently and contract-readable.

## How it works

- The proof is split into chunks of up to 24,575 bytes. Each chunk is deployed as a code-only "data
  contract" whose runtime code is `0x00 ‖ chunk`. The `0x00` (STOP) makes calls no-ops; the bytes are
  read back with `EXTCODECOPY` / `eth_getCode`.
- `contracts/ProofRegistry.sol` indexes chunks by **receipt commitment** (8 BabyBear limbs,
  big-endian = the hex in the file name; a hash chain over the receipt roots of all ballot groups).
  `register` reassembles the chunks on-chain and checks size and keccak256, so an entry always points
  at exactly the committed bytes. Optionally it stores the 45-u32 public statement (initial and final
  state: nullifier key, eligibility root, election id, tally, receipt commitment; plus the ballot
  count) and checks the statement's receipt commitment (`statement[36..44]`) equals the key and every
  limb is canonical (`< p`). Only a single (merged) proof can be stored; publish separate group proofs
  elsewhere.
- `read(root)` returns the whole proof; `getEntry(root)` returns metadata + statement.

Measured on anvil for a 345,816-byte proof: 15 chunk txs (~5.37M gas each) + `register` (~0.93M)
= **~76.5M gas** in total. Every tx is far below the 16.7M per-tx cap.

## Build and test

```bash
forge test                  # 10 contract tests incl. a full-size 15-chunk proof
cargo test --release        # Rust unit tests (build.rs runs `forge build` first)
cargo build --release       # -> target/release/voter-chain
```

## Use (local anvil)

```bash
anvil                                            # terminal 1
B=target/release/voter-chain
REG=$($B deploy-registry)
$B upload --registry $REG --proof ../proofs/results/<folder>/final.bin   # root and statement from final.json beside it
$B info   --registry $REG --root <hex>
$B fetch  --registry $REG --root <hex> --out proof.bin && cmp proof.bin ../proofs/results/<folder>/final.bin
```

`--statement` takes a bare 45-number array or the aggregator's whole JSON response (it reads
its `statement` field). Without `PRIVATE_KEY`, the anvil dev key is used, but only on chain 31337.

## Sepolia

```bash
export RPC_URL=https://<your-sepolia-rpc>
export PRIVATE_KEY=0x...                         # funded Sepolia account; never commit it
B=target/release/voter-chain
REG=$($B deploy-registry)
$B upload --registry $REG --proof ../proofs/results/<folder>/final.bin --dry-run   # gas/cost estimate
$B upload --registry $REG --proof ../proofs/results/<folder>/final.bin
```

Uploads are resumable. Deployed chunk addresses are saved in `deployments/<chainId>-<root>.json`.
Re-running `upload` reuses every chunk whose on-chain code still matches. `--parallel N` (default 5)
sets how many chunk txs are in flight at once.
