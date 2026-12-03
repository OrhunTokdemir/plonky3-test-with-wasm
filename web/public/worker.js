// Module worker: loads the wasm once, then runs commands from the page.
// Each worker has its own wasm instance; timings use performance.now() around the wasm call only.
import init, {
  Election, prove_ballot, prove_ballot_signed, check_election_package, rogue_package, verify_receipt, min_depth, max_depth, default_depth,
  recommended_max_depth, max_turnout_depth, max_group_depth,
} from "/pkg/voter_stark_wasm.js";

const ready = init();
let election = null;

/** SHA-256 of the registrar's public key, as the hex fingerprint the registrar publishes. */
async function fingerprint(key) {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(key)));
  return Array.from(h, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * The voter device's checks before proving: is this election package really from the registrar
 * whose key fingerprint and election id were published, and is my own registration in its signed
 * voter list? Returns "Ok(())" or "Err(<reason>)".
 */
async function checkPackage(pkg, pinned, secret, path) {
  if ((await fingerprint(pkg.registrarKey)) !== pinned.fingerprint) return "Err(NotOfficialRegistrar)";
  if (pkg.electionId !== pinned.electionId) return "Err(WrongElection)";
  return check_election_package(pkg.electionId, pkg.depth, pkg.root, new Uint8Array(pkg.rootSignature), new Uint8Array(pkg.registrarKey), secret, path);
}

self.onmessage = async ({ data: msg }) => {
  try {
    await ready;
    let out = {};
    let transfer = [];
    const t0 = performance.now();
    switch (msg.cmd) {
      case "ping":
        // Supported voter-tree depths and aggregation limits, straight from Rust (src/tree.rs).
        out = {
          minDepth: min_depth(), maxDepth: max_depth(), defaultDepth: default_depth(), recommendedMaxDepth: recommended_max_depth(),
          maxTurnoutDepth: max_turnout_depth(), maxGroupDepth: max_group_depth(),
        };
        break;
      case "setup":
        election?.free();
        election = new Election(msg.depth);
        {
          const registrarKey = Array.from(election.registrar_key());
          out = {
            secrets: election.secrets(), leaves: election.leaves(), electionId: election.election_id(), depth: election.depth(),
            root: Array.from(election.root()), rootSignature: Array.from(election.root_signature()),
            registrarKey, fingerprint: await fingerprint(registrarKey),
            // Only the voters who will vote get their path (all paths at depth 16 would be ~37 MB).
            paths: Object.fromEntries((msg.voters ?? [0]).map((i) => [i, Array.from(election.path(i))])),
          };
        }
        break;
      case "paths":
        out = { paths: Object.fromEntries(msg.voters.map((i) => [i, Array.from(election.path(i))])) };
        break;
      case "checkPackage":
        // `raw`: only the cryptographic part (signature + membership), without the published-key checks.
        out = {
          result: await checkPackage(msg.pkg, msg.pinned, msg.secret, msg.path),
          raw: check_election_package(msg.pkg.electionId, msg.pkg.depth, msg.pkg.root, new Uint8Array(msg.pkg.rootSignature), new Uint8Array(msg.pkg.registrarKey), msg.secret, msg.path),
        };
        break;
      case "prove": {
        // Voter device: refuses (reply `refused`) unless the package checks out; then proves
        // against the registrar's signed root.
        const check = await checkPackage(msg.pkg, msg.pinned, msg.secret, msg.path);
        if (check !== "Ok(())") {
          out = { refused: check };
          break;
        }
        const p = msg.pkg;
        const b = prove_ballot_signed(p.electionId, p.depth, p.root, new Uint8Array(p.rootSignature), new Uint8Array(p.registrarKey), msg.secret, msg.path, msg.vote);
        out = { nullifier: b.nullifier, proof: b.proof };
        b.free();
        transfer = [out.proof.buffer];
        break;
      }
      case "proveUnchecked": {
        // Attacker's modified software: no package checks, tree rebuilt from the given secrets.
        const b = prove_ballot(msg.secrets, msg.electionId, msg.depth, msg.index, msg.vote);
        out = { nullifier: b.nullifier, proof: b.proof };
        b.free();
        transfer = [out.proof.buffer];
        break;
      }
      case "roguePackage": {
        const r = rogue_package(msg.leaves, msg.electionId, msg.depth, msg.voter);
        out = { root: Array.from(r.root), rootSignature: Array.from(r.signature), registrarKey: Array.from(r.key), path: Array.from(r.path) };
        r.free();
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
        // Path in the ballot's group, the published group receipt roots (flattened), and the
        // receipt commitment from the proven statement.
        out = { found: verify_receipt(msg.nullifier, msg.vote, msg.path, msg.group, msg.groupRoots.flat(), msg.commitment) };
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
