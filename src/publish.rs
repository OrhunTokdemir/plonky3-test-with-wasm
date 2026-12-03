//! Where results are saved, shared by the aggregator, the CLI demo and `verify-election`.
//!
//! ```text
//! proofs/
//!   README.md                      this layout, in plain words (written once)
//!   results/<stamp>_e<election>_<n>-ballots_<commitment[..8]>/
//!     final.bin, final.json        THE final proof (merged, or the only group) and its statement
//!     election.json                signed election, group receipt roots, which files are here
//!     groups/group-<i>.bin|json    every group proof and statement
//!     merges/merge-<level>-<i>.bin|json   the merge tree (absent without merging)
//!     ballots/<nullifier>.bin      this election's ballots (`proof_store` format)
//!     job.json                     the web job record, when the web app ran it
//!   work/
//!     jobs/<job id>.json           web job records (the newest 50 are kept)
//!     checkpoints/<job id>/        finished groups of a running job; deleted after success
//! ```
//!
//! Every folder is created when needed, so any of them can be deleted.

use std::path::{Path, PathBuf};

use p3_field::PrimeField32;

use crate::hash::Digest;

pub const PROOFS_DIR: &str = "proofs";
pub const RESULTS_DIR: &str = "proofs/results";
pub const WORK_DIR: &str = "proofs/work";
/// Checkpoints of running jobs; the aggregator only accepts (and deletes) folders inside it.
pub const CHECKPOINTS_DIR: &str = "proofs/work/checkpoints";
/// Name of the final proof in a result folder (`final.bin`, statement in `final.json`).
pub const FINAL: &str = "final";
pub const GROUPS_SUBDIR: &str = "groups";
pub const MERGES_SUBDIR: &str = "merges";
pub const BALLOTS_SUBDIR: &str = "ballots";

/// 64 hex digits, one 8-digit limb after the other (the receipt commitment as `chain/` reads it).
pub fn digest_hex(d: &Digest) -> String {
    d.iter().map(|x| format!("{:08x}", x.as_canonical_u32())).collect()
}

/// Local time as `YYYY-MM-DD_HHMMSS` (from `date`; UTC with a `Z` suffix if that fails).
pub fn stamp() -> String {
    let local = std::process::Command::new("date")
        .arg("+%Y-%m-%d_%H%M%S")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| s.len() == 17 && s.bytes().all(|b| b.is_ascii_digit() || b == b'-' || b == b'_'));
    local.unwrap_or_else(utc_stamp)
}

fn utc_stamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil date from days since 1970-01-01 (H. Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}_{:02}{:02}{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// `proofs/results/<stamp>_e<election>_<n>-ballots[_<commitment[..8]>]`.
pub fn result_dir(election_id: u32, ballots: usize, commitment: Option<&Digest>) -> PathBuf {
    let mut name = format!("{}_e{election_id}_{ballots}-ballot{}", stamp(), if ballots == 1 { "" } else { "s" });
    if let Some(c) = commitment {
        name.push('_');
        name.push_str(&digest_hex(c)[..8]);
    }
    Path::new(RESULTS_DIR).join(name)
}

/// Write `proofs/README.md` (the layout above) unless it exists.
pub fn write_readme() {
    let path = Path::new(PROOFS_DIR).join("README.md");
    if path.exists() {
        return;
    }
    let _ = std::fs::create_dir_all(PROOFS_DIR);
    let _ = std::fs::write(path, README);
}

const README: &str = "\
# Saved proofs

Written by the aggregator (web app or `cargo run --bin aggregator`) and the CLI demo
(`cargo run`). Every folder is created again when needed, so anything here can be deleted.

## results/ — one folder per aggregated election (keep these)

Folder name: `<date>_<time>_e<election id>_<n>-ballots_<first 8 hex digits of the receipt commitment>`.

| File | What it is |
|---|---|
| `final.bin` | **The final proof**: the merged proof of all groups (or the only group's proof). This is the file to verify or to upload to Ethereum (`chain/`). Missing when several groups were kept unmerged. |
| `final.json` | The public statement the final proof proves: voter-list root, election id, tally, receipt commitment, ballot count. |
| `election.json` | The signed election (root, signature, registrar key), the group receipt roots and which files are here. `verify-election` starts from it. |
| `groups/` | One proof per group of ballots. |
| `merges/` | The merge tree that turns the group proofs into `final.bin` (`merge-<level>-<i>`; the highest level is `final.bin`). |
| `ballots/` | Every ballot proof of this election, one file per nullifier. |
| `job.json` | The web app's job record (log, timings, memory), when the web app ran it. |
| `registrar-key.bin` | Written by `verify-election`: compare its SHA-256 with the published fingerprint. |

Check a result yourself: `cargo run --release --bin verify-election -- proofs/results/<folder>`.

## work/ — scratch space of the web app (safe to delete when no job runs)

| Folder | What it is | If deleted |
|---|---|---|
| `work/jobs/` | Job records (the newest 50 are kept). | Old job ids can no longer be loaded in the web app. |
| `work/checkpoints/` | Finished groups of a running or failed job, removed after success. | \"Restart, reusing finished groups\" proves those groups again. |

Older layouts (`aggregate-<hex>/`, `aggregate-<hex>.bin`, `ballots/`, `jobs/` directly under
`proofs/`) are no longer written and can be deleted; `verify-election` still reads old
`aggregate-<hex>/` folders.
";

/// What [`save_result`] wrote (paths as strings, relative to the repository).
#[cfg(feature = "aggregation")]
pub struct Saved {
    pub dir: String,
    /// `(file, bytes)` per group.
    pub groups: Vec<(String, usize)>,
    /// `(file, bytes, statement)` per merge node, level by level (level 1 first).
    pub merges: Vec<Vec<(String, usize, Vec<u32>)>>,
    /// `final.bin`, if there is a single final proof.
    pub final_file: Option<String>,
    /// Bytes of the final proof, or of all group proofs without one.
    pub final_bytes: usize,
}

/// Publish an aggregated election into `dir`: `final.bin|json`, `election.json`,
/// `groups/`, `merges/`. Ballots go to `<dir>/ballots` separately ([`ballots_dir`]).
#[cfg(feature = "aggregation")]
pub fn save_result(
    dir: &Path,
    agg: &crate::election::ElectionAggregate,
    signed: &crate::registry::SignedRoot,
    registrar_key: Option<&[u8]>,
) -> std::io::Result<Saved> {
    use crate::aggregate::{AggProof, AggregateStatement, serialize_agg};

    write_readme();
    let show = |p: &Path| p.display().to_string();
    let write = |sub: Option<&str>, name: &str, proof: &AggProof, st: &AggregateStatement| -> std::io::Result<(String, usize)> {
        let folder = sub.map_or_else(|| dir.to_path_buf(), |s| dir.join(s));
        std::fs::create_dir_all(&folder)?;
        let bytes = serialize_agg(proof);
        let file = folder.join(format!("{name}.bin"));
        std::fs::write(&file, &bytes)?;
        std::fs::write(folder.join(format!("{name}.json")), serde_json::to_vec(&st.to_u32s()).expect("json"))?;
        Ok((show(&file), bytes.len()))
    };
    let groups = agg
        .groups
        .iter()
        .enumerate()
        .map(|(i, g)| write(Some(GROUPS_SUBDIR), &format!("group-{i}"), &g.proof, &g.statement))
        .collect::<std::io::Result<Vec<_>>>()?;
    let mut merges = Vec::new();
    if let Some(tree) = &agg.merged {
        for (lvl, level) in tree.levels.iter().enumerate().skip(1) {
            let mut out = Vec::new();
            for (i, n) in level.iter().enumerate() {
                let (file, bytes) = write(Some(MERGES_SUBDIR), &format!("merge-{lvl}-{i}"), &n.proof, &n.statement)?;
                out.push((file, bytes, n.statement.to_u32s()));
            }
            merges.push(out);
        }
    }
    let final_proof: Option<(&AggProof, AggregateStatement)> = match &agg.merged {
        Some(tree) => Some((&*tree.root().proof, tree.root().statement)),
        None if agg.groups.len() == 1 => Some((&agg.groups[0].proof, agg.groups[0].statement)),
        None => None,
    };
    let (final_file, final_bytes) = match final_proof {
        Some((p, st)) => {
            let (file, bytes) = write(None, FINAL, p, &st)?;
            (Some(file), bytes)
        }
        None => (None, groups.iter().map(|(_, b)| b).sum()),
    };
    let election = serde_json::json!({
        "format": "voter-stark-election/v1",
        "electionId": signed.election_id,
        "depth": signed.depth,
        "root": signed.root.map(|x| x.as_canonical_u32()),
        "rootSignature": signed.signature.encode().to_vec(),
        "registrarKey": registrar_key,
        "turnout": agg.plan.turnout,
        "groupDepth": agg.plan.group_depth,
        "groups": agg.plan.groups,
        "merged": agg.merged.as_ref().map(|t| t.levels.len() - 1),
        "statement": agg.statement.to_u32s(),
        "receiptCommitment": digest_hex(&agg.statement.receipt_commitment()),
        "groupRoots": agg.group_roots().iter().map(|r| r.map(|x| x.as_canonical_u32())).collect::<Vec<_>>(),
        "files": {
            "final": final_file.as_ref().map(|_| format!("{FINAL}.bin")),
            "groups": format!("{GROUPS_SUBDIR}/group-<i>.bin|json"),
            "merges": agg.merged.as_ref().map(|_| format!("{MERGES_SUBDIR}/merge-<level>-<i>.bin|json")),
            "ballots": format!("{BALLOTS_SUBDIR}/<nullifier>.bin"),
        },
        "note": if final_file.is_some() {
            "final.bin is the final proof; verify everything with `verify-election <this folder>`"
        } else {
            "unmerged: there is no single final proof; verify the group proofs and their chain with `verify-election <this folder>`"
        },
    });
    std::fs::write(dir.join("election.json"), serde_json::to_vec_pretty(&election).expect("json"))?;
    Ok(Saved { dir: show(dir), groups, merges, final_file, final_bytes })
}

/// `<result folder>/ballots`.
pub fn ballots_dir(dir: &Path) -> PathBuf {
    dir.join(BALLOTS_SUBDIR)
}

/// A proof file of a result folder: `<dir>/<sub>/<name>.bin`, or `<dir>/<name>.bin` in the
/// older flat layout. Returns the path without extension.
pub fn find_proof(dir: &Path, sub: &str, name: &str) -> PathBuf {
    let nested = dir.join(sub).join(name);
    if nested.with_extension("bin").exists() { nested } else { dir.join(name) }
}

/// A checkpoint folder from a request: must be a subfolder of [`CHECKPOINTS_DIR`] (it is deleted
/// after a successful run, so nothing else may be named here).
pub fn checkpoint_dir(p: &str) -> Result<PathBuf, String> {
    let path = Path::new(p);
    let clean = !path.is_absolute()
        && path.components().all(|c| matches!(c, std::path::Component::Normal(_)))
        && path.starts_with(CHECKPOINTS_DIR)
        && path.components().count() > Path::new(CHECKPOINTS_DIR).components().count();
    if clean { Ok(path.to_path_buf()) } else { Err(format!("checkpointDir must be a folder inside {CHECKPOINTS_DIR}/")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamp_and_names() {
        let s = stamp();
        assert!(s.len() == 17 || s.len() == 18, "{s}");
        assert!(utc_stamp().ends_with('Z'));
        let d = result_dir(7, 1, None);
        assert!(d.starts_with(RESULTS_DIR) && d.to_string_lossy().ends_with("_e7_1-ballot"));
    }

    #[test]
    fn checkpoint_dirs_are_confined() {
        assert!(checkpoint_dir("proofs/work/checkpoints/abc").is_ok());
        for bad in ["proofs/work/checkpoints", "proofs/results/x", "/tmp/x", "proofs/work/checkpoints/../x", "proofs/work/checkpoints/x/../../y"] {
            assert!(checkpoint_dir(bad).is_err(), "{bad}");
        }
    }
}
