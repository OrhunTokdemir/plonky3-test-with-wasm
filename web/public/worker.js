// Module worker: loads the wasm once, then runs commands from the page.
// Each worker has its own wasm instance; timings use performance.now() around the wasm call only.
import init, { Election, prove_ballot, verify_receipt, min_depth, max_depth, default_depth } from "/pkg/voter_stark_wasm.js";

const ready = init();
let election = null;

self.onmessage = async ({ data: msg }) => {
  try {
    await ready;
    let out = {};
    let transfer = [];
    const t0 = performance.now();
    switch (msg.cmd) {
      case "ping":
        // Supported voter-tree depths, straight from Rust (src/tree.rs).
        out = { minDepth: min_depth(), maxDepth: max_depth(), defaultDepth: default_depth() };
        break;
      case "setup":
        election?.free();
        election = new Election(msg.depth);
        out = {
          secrets: election.secrets(), leaves: election.leaves(), electionId: election.election_id(), depth: election.depth(),
          root: Array.from(election.root()), rootSignature: Array.from(election.root_signature()),
        };
        break;
      case "prove": {
        const b = prove_ballot(msg.secrets, msg.electionId, msg.depth, msg.index, msg.vote);
        out = { nullifier: b.nullifier, proof: b.proof };
        b.free();
        transfer = [out.proof.buffer];
        break;
      }
      case "submit":
        out = { result: election.submit(msg.nullifier, msg.vote, msg.proof) };
        break;
      case "checkProof":
        out = { result: election.check_proof(msg.nullifier, msg.vote, msg.proof) };
        break;
      case "tally":
        out = { tally: Array.from(election.tally()) };
        break;
      case "checkReceipt":
        out = { found: verify_receipt(msg.nullifier, msg.vote, msg.path, msg.receiptRoot) };
        break;
      default:
        throw new Error(`unknown cmd ${msg.cmd}`);
    }
    const ms = performance.now() - t0;
    self.postMessage({ id: msg.id, ok: true, ms, ...out }, transfer);
  } catch (e) {
    self.postMessage({ id: msg.id, ok: false, error: String(e) });
  }
};
