// Security test catalog: every test tries to sneak something false past the system and must be
// rejected. Plain-language texts are shown in the UI and the reports.

export type BallotAttack =
  | "tamperedProof" | "truncatedProof" | "wrongVote" | "outOfRangeVote" | "forgedNullifier" | "nonCanonicalNullifier"
  | "notInTree" | "otherElection" | "otherDepth" | "replay" | "doubleVote";
export type BatchAttack = "tamperedProof" | "wrongVote" | "duplicate" | "duplicateAcrossGroups" | "otherElection" | "wrongRoot" | "missingBallot";
export type ReceiptAttack = "wrongVote" | "corruptPath" | "otherPath";
export type PackageAttack =
  | "alteredRoot" | "rogueRegistrar" | "otherRegistrar" | "otherElection" | "otherDepth" | "flippedSignature" | "truncatedSignature"
  | "wrongPath" | "swappedSecret" | "serverSignature";

export type TestGroup = "package" | "ballot" | "batch" | "aggregate" | "receipt";

type Base = { id: string; title: string; what: string; why: string; expected: string; estS: number };
export type TestDef =
  | (Base & { group: "package"; kind: PackageAttack; server?: boolean })
  | (Base & { group: "ballot"; kind: BallotAttack; afterVoting?: boolean })
  | (Base & { group: "batch"; kind: BatchAttack; circuit: boolean })
  | (Base & { group: "aggregate"; match: string; /** Needs an aggregate of at least two groups. */ groups?: boolean })
  | (Base & { group: "receipt"; kind: ReceiptAttack });

export const GROUPS: { id: TestGroup; title: string; where: string; intro: string }[] = [
  {
    id: "package",
    title: "Voter checks the registrar's root",
    where: "your browser (the voter's device)",
    intro: "Before proving, a voter's device must be sure the voter list (Merkle root) it proves against really comes from the registrar. The registrar publishes its key fingerprint and the election id on a trusted channel; the device checks the ML-DSA-65 signature over (election id, depth, root) and that its own registration is in that signed list. Each test hands the device a manipulated election package; it must refuse to prove.",
  },
  {
    id: "ballot",
    title: "Ballot box",
    where: "your browser",
    intro: "A single voter (or someone pretending to be one) submits a manipulated ballot. The ballot box must refuse it, and a refused ballot must not use up the real voter's vote.",
  },
  {
    id: "batch",
    title: "Aggregator: bad ballot in the batch",
    where: "server",
    intro: "Someone hands the aggregation server a batch that contains a bad ballot. No aggregate proof may come out of it. The server checks each ballot first (fast pre-check); with “also test the circuit alone” the same batch goes straight into the recursive circuit, which must reject it on its own. The server sorts the ballots by nullifier and splits them into groups; a double vote must be caught inside a group and across two groups.",
  },
  {
    id: "aggregate",
    title: "Aggregate proof: forged results",
    where: "server",
    intro: "After an honest aggregate exists, we try to pass off a modified proof or modified results (tally, roots, election id, ballot count, nullifier range), groups in the wrong order or left out, and a modified merged result. The independent verifier must reject every one. The test election's honest aggregate uses two groups and one merge so the group tests apply. All of them run inside one aggregation job.",
  },
  {
    id: "receipt",
    title: "Receipts",
    where: "your browser",
    intro: "A voter checks their receipt against the aggregate. A receipt must only confirm the exact (nullifier, vote) that was counted.",
  },
];

export const TESTS: TestDef[] = [
  // Voter checks the registrar's root
  { id: "v-root", group: "package", kind: "alteredRoot", title: "Altered voter-list root", what: "Change one number of the Merkle root in the package, keep the registrar's real signature.", why: "Otherwise a man in the middle could make voters prove against a different voter list.", expected: "Device refuses: signature does not match.", estS: 1 },
  { id: "v-rogue", group: "package", kind: "rogueRegistrar", title: "Fake registrar with its own key", what: "An attacker copies the voter's (public) leaf into their own voter list full of fake voters, signs it with their own key and ships that key in the package. Signature and membership both check out.", why: "This is ballot stuffing with a fake list. Only comparing the key with the published fingerprint reveals it.", expected: "Device refuses: not the published registrar key.", estS: 2 },
  { id: "v-otherreg", group: "package", kind: "otherRegistrar", title: "Another registrar's signed root", what: "A root genuinely signed by a different registrar, presented as signed by ours.", why: "A valid signature by someone else must not count as our registrar's.", expected: "Device refuses: signature does not match.", estS: 3 },
  { id: "v-eid", group: "package", kind: "otherElection", title: "Package for another election", what: "The same signed root, but the package claims another election id.", why: "A voter list must not be reused for a different election.", expected: "Device refuses: wrong election (and the signature covers the id).", estS: 1 },
  { id: "v-depth", group: "package", kind: "otherDepth", title: "Different tree depth", what: "The same root and signature, but the package claims a different tree depth.", why: "The depth is signed; it decides which proof shape is valid.", expected: "Device refuses: signature does not match.", estS: 1 },
  { id: "v-sigflip", group: "package", kind: "flippedSignature", title: "Modified signature", what: "Flip one bit of the registrar's ML-DSA-65 signature.", why: "A signature must not survive any change.", expected: "Device refuses: signature does not match.", estS: 1 },
  { id: "v-sigtrunc", group: "package", kind: "truncatedSignature", title: "Cut-off signature", what: "Send only the first half of the signature.", why: "Malformed data must be refused cleanly, not crash the device.", expected: "Device refuses: malformed signature.", estS: 1 },
  { id: "v-path", group: "package", kind: "wrongPath", title: "Path from another voter list", what: "The genuine signed root, but the voter gets a Merkle path from a different tree.", why: "The voter must confirm their own registration is under the signed root before voting.", expected: "Device refuses: not in the signed voter list.", estS: 3 },
  { id: "v-swap", group: "package", kind: "swappedSecret", title: "Someone else's secret", what: "The genuine package and path, but paired with another voter's secret.", why: "A credential only works at its own place in the signed list.", expected: "Device refuses: not in the signed voter list.", estS: 1 },
  { id: "v-server", group: "package", kind: "serverSignature", server: true, title: "Forged signature sent to the server", what: "Send the aggregation server the honest ballots with a modified registrar signature.", why: "The server must also refuse to aggregate for a voter list the registrar did not sign.", expected: "Job fails: registrar signature does not match.", estS: 3 },
  // Ballot box
  { id: "b-tamper", group: "ballot", kind: "tamperedProof", title: "Tampered proof", what: "Change a single bit in the middle of a valid ballot proof.", why: "A proof must not survive any modification, or proofs could be forged by editing real ones.", expected: "Rejected: invalid proof.", estS: 2 },
  { id: "b-truncate", group: "ballot", kind: "truncatedProof", title: "Cut-off proof", what: "Send only the first half of a valid proof.", why: "Malformed data must be refused cleanly, not crash the ballot box.", expected: "Rejected: malformed proof.", estS: 2 },
  { id: "b-vote", group: "ballot", kind: "wrongVote", title: "Vote changed after proving", what: "Prove a vote for candidate 0, then submit the ballot as a vote for candidate 1.", why: "The vote is bound into the proof; changing it afterwards would let anyone flip votes in transit.", expected: "Rejected: invalid proof.", estS: 2 },
  { id: "b-range", group: "ballot", kind: "outOfRangeVote", title: "Non-existent candidate", what: "Submit a valid proof but claim a vote for candidate 3 (only 0, 1, 2 exist).", why: "Votes for invalid options must never reach the tally.", expected: "Rejected: invalid vote.", estS: 2 },
  { id: "b-nullifier", group: "ballot", kind: "forgedNullifier", title: "Fake nullifier", what: "Valid proof, but with a random nullifier instead of the voter's real one.", why: "Otherwise one voter could vote many times under made-up nullifiers.", expected: "Rejected: invalid proof.", estS: 2 },
  { id: "b-canonical", group: "ballot", kind: "nonCanonicalNullifier", title: "Out-of-range number", what: "Send a nullifier containing a number larger than the field allows (≥ p).", why: "Two encodings of the same value could bypass the double-vote check.", expected: "Rejected before verification.", estS: 2 },
  { id: "b-outsider", group: "ballot", kind: "notInTree", title: "Voter not on the list", what: "Someone with an unregistered secret builds a proof against a fake voter list.", why: "Only registered voters may vote.", expected: "Rejected: invalid proof (wrong root).", estS: 2 },
  { id: "b-election", group: "ballot", kind: "otherElection", title: "Ballot from another election", what: "Submit a fully valid ballot that belongs to a different election (other registrar, other list).", why: "Ballots must not be reusable across elections.", expected: "Rejected: invalid proof.", estS: 4 },
  { id: "b-depth", group: "ballot", kind: "otherDepth", title: "Ballot for a different tree size", what: "Submit a valid ballot from an election whose voter tree has another depth.", why: "The tree depth is signed; a proof for one depth must never pass as another.", expected: "Rejected: invalid proof (shape).", estS: 4 },
  { id: "b-replay", group: "ballot", kind: "replay", afterVoting: true, title: "Replay a counted ballot", what: "Send an already accepted ballot a second time.", why: "Copying a ballot must not count it twice.", expected: "Rejected: double vote.", estS: 1 },
  { id: "b-double", group: "ballot", kind: "doubleVote", afterVoting: true, title: "Vote twice", what: "A voter who already voted makes a brand-new proof for a different candidate.", why: "One person, one vote, even with a fresh valid proof.", expected: "Rejected: double vote.", estS: 2 },
  // Aggregator
  { id: "g-tamper", group: "batch", kind: "tamperedProof", circuit: true, title: "Tampered ballot in the batch", what: "Flip one bit in one ballot proof of the batch.", why: "A broken ballot must not be absorbed into a valid-looking aggregate.", expected: "Job fails: invalid ballot.", estS: 4 },
  { id: "g-vote", group: "batch", kind: "wrongVote", circuit: true, title: "Changed vote in the batch", what: "Change the vote of one ballot in the batch after it was proven.", why: "Would shift the tally without anyone noticing.", expected: "Job fails: invalid ballot.", estS: 4 },
  { id: "g-dup", group: "batch", kind: "duplicate", circuit: true, title: "Same ballot twice", what: "Replace one ballot with a copy of another, so one nullifier appears twice.", why: "Would count one voter twice in the final result.", expected: "Job fails: duplicate nullifier.", estS: 4 },
  { id: "g-dup-groups", group: "batch", kind: "duplicateAcrossGroups", circuit: true, title: "Same ballot twice, in two groups", what: "Copy the ballot with the 3rd-lowest nullifier over the lowest one and split the batch into groups of 2, so the two copies land at the end of one group and the start of the next.", why: "Each group alone looks fine; only the link between groups (first nullifier of the next group must be larger) stops the double vote.", expected: "Job fails: duplicate nullifier (circuit alone: the group proof fails).", estS: 30 },
  { id: "g-election", group: "batch", kind: "otherElection", circuit: true, title: "Foreign ballot in the batch", what: "Replace one ballot with a valid ballot from another election.", why: "Every counted ballot must belong to this election's voter list.", expected: "Job fails: invalid ballot.", estS: 5 },
  { id: "g-root", group: "batch", kind: "wrongRoot", circuit: true, title: "Wrong voter list", what: "Send the batch claiming another election's voter-list root.", why: "The aggregate must be tied to the signed voter list.", expected: "Job fails: registrar signature does not match (circuit alone: invalid ballots).", estS: 5 },
  { id: "g-missing", group: "batch", kind: "missingBallot", circuit: false, title: "Dropped ballot", what: "The aggregator leaves one accepted ballot out of the batch.", why: "Any turnout is a valid election, so the proof itself cannot know a ballot is missing; the proven ballot count must be compared with the ballot box, and the dropped voter finds no receipt.", expected: "Detected: proven count is lower than the ballot box count.", estS: 30 },
  // Aggregate proof
  { id: "a-flip20", group: "aggregate", match: "(20%)", title: "Modified aggregate proof (20 %)", what: "Flip one bit at 20 % of the aggregate proof.", why: "The final proof must be tamper-evident everywhere.", expected: "Verifier rejects.", estS: 0 },
  { id: "a-flip50", group: "aggregate", match: "(50%)", title: "Modified aggregate proof (50 %)", what: "Flip one bit in the middle of the aggregate proof.", why: "Same as above, another position.", expected: "Verifier rejects.", estS: 0 },
  { id: "a-flip80", group: "aggregate", match: "(80%)", title: "Modified aggregate proof (80 %)", what: "Flip one bit at 80 % of the aggregate proof.", why: "Same as above, another position.", expected: "Verifier rejects.", estS: 0 },
  { id: "a-flipend", group: "aggregate", match: "(end)", title: "Modified aggregate proof (end)", what: "Flip one bit near the end of the aggregate proof.", why: "Same as above, last part of the proof.", expected: "Verifier rejects.", estS: 0 },
  { id: "a-tally", group: "aggregate", match: "tally inflated", title: "Inflated tally", what: "Claim one extra vote for candidate 0 with the real proof.", why: "The announced result must be exactly what was proven.", expected: "Verifier rejects.", estS: 0 },
  { id: "a-rotate", group: "aggregate", match: "tally rotated", title: "Votes moved between candidates", what: "Shift votes between candidates, keeping the total the same.", why: "Catches result swaps that a simple total check would miss.", expected: "Verifier rejects.", estS: 0 },
  { id: "a-receipt", group: "aggregate", match: "receipt commitment changed", title: "Different receipt commitment", what: "Claim a different receipt commitment (the hash over all group receipt roots) with the real proof.", why: "Voters' receipts must refer to the ballots actually counted.", expected: "Verifier rejects.", estS: 0 },
  { id: "a-root", group: "aggregate", match: "eligibility root changed", title: "Different voter list", what: "Claim the proof is for a different voter-list root.", why: "A result must not be re-labelled for another voter list.", expected: "Verifier rejects.", estS: 0 },
  { id: "a-eid", group: "aggregate", match: "election id changed", title: "Different election id", what: "Claim the proof is for another election.", why: "A result must not be re-used for another election.", expected: "Verifier rejects.", estS: 0 },
  { id: "a-count", group: "aggregate", match: "ballot count inflated", title: "Inflated ballot count", what: "Claim one more counted ballot than the proof contains.", why: "The count is compared with the ballot box; it must be exactly what was proven.", expected: "Verifier rejects.", estS: 0 },
  { id: "a-keyfirst", group: "aggregate", match: "nullifier range moved", title: "Moved nullifier range", what: "Change the first nullifier key in the statement.", why: "The key range links groups together; a forged range could hide a double vote at a group border.", expected: "Verifier rejects.", estS: 0 },
  { id: "a-keyshrink", group: "aggregate", match: "range shrunk", title: "Overlapping nullifier ranges", what: "Claim a group ends at a smaller key, so its range would overlap the next group.", why: "Overlapping ranges are exactly how one nullifier could be counted in two groups.", expected: "Verifier rejects.", estS: 0 },
  { id: "a-order", group: "aggregate", match: "out of order", groups: true, title: "Groups in the wrong order", what: "Publish the group proofs in another order.", why: "Sorted, linked groups are what proves there is no double vote between groups.", expected: "Chain check rejects.", estS: 0 },
  { id: "a-drop", group: "aggregate", match: "first group dropped", groups: true, title: "A whole group left out", what: "Publish the election result without its first group.", why: "Dropping a group would silently drop its voters.", expected: "Rejected: the chain no longer starts at the empty tally.", estS: 0 },
  { id: "a-merged", group: "aggregate", match: "merged proof: tally inflated", groups: true, title: "Inflated tally on the merged proof", what: "Claim one extra vote on the single merged proof.", why: "The merged proof is what most people will check.", expected: "Verifier rejects.", estS: 0 },
  // Receipts
  { id: "r-vote", group: "receipt", kind: "wrongVote", title: "Receipt for another vote", what: "A voter checks a different vote than the one they cast, using their real receipt.", why: "A receipt must not 'confirm' a vote that was not counted (e.g. under coercion).", expected: "Not found in the aggregate.", estS: 1 },
  { id: "r-path", group: "receipt", kind: "corruptPath", title: "Corrupted receipt", what: "Change one number in the voter's receipt path.", why: "Only an exact receipt may verify.", expected: "Not found in the aggregate.", estS: 1 },
  { id: "r-other", group: "receipt", kind: "otherPath", title: "Someone else's receipt", what: "A voter uses another voter's receipt path for their own ballot.", why: "Receipts are personal; they must not be transferable.", expected: "Not found in the aggregate.", estS: 1 },
];

export const testById = (id: string) => TESTS.find((t) => t.id === id)!;

export type SuitePreset = "quick" | "standard" | "full";
export const SUITE_PRESETS: { id: SuitePreset; label: string; note: string }[] = [
  { id: "quick", label: "Quick", note: "voter-device and ballot box tests only (browser)" },
  { id: "standard", label: "Standard", note: "all tests, server checks with the fast pre-check" },
  { id: "full", label: "Full", note: "all tests, and every aggregator test also against the circuit alone" },
];

export function presetSelection(p: SuitePreset): { ids: string[]; circuit: boolean } {
  if (p === "quick") return { ids: TESTS.filter((t) => t.group === "ballot" || (t.group === "package" && !t.server)).map((t) => t.id), circuit: false };
  return { ids: TESTS.map((t) => t.id), circuit: p === "full" };
}
