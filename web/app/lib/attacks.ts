// Catalog of opt-in attacks. Every one must be rejected; an accepted attack is a vulnerability.

export type BallotAttack =
  | "tamperedProof" | "truncatedProof" | "wrongVote" | "outOfRangeVote" | "forgedNullifier" | "nonCanonicalNullifier"
  | "notInTree" | "otherElection" | "otherDepth" | "replay" | "doubleVote";

export type BatchAttack = "tamperedProof" | "wrongVote" | "duplicate" | "otherElection" | "wrongRoot" | "missingBallot";

export type ReceiptAttack = "wrongVote" | "corruptPath" | "otherPath";

export type AttackInfo<K extends string> = { kind: K; label: string; description: string; expected: string; needsAccepted?: boolean };

export const BALLOT_ATTACKS: AttackInfo<BallotAttack>[] = [
  { kind: "tamperedProof", label: "Tampered proof", description: "Flip one bit in the middle of a valid proof before submitting.", expected: "InvalidProof / MalformedProof" },
  { kind: "truncatedProof", label: "Truncated proof", description: "Submit only the first half of a valid proof's bytes.", expected: "MalformedProof" },
  { kind: "wrongVote", label: "Claim another vote", description: "Prove vote v, then submit the ballot claiming vote v+1.", expected: "InvalidProof" },
  { kind: "outOfRangeVote", label: "Out-of-range vote", description: "Submit a valid proof claiming candidate 3 (only 0–2 exist).", expected: "InvalidVote" },
  { kind: "forgedNullifier", label: "Forged nullifier", description: "Valid proof, but a random nullifier (e.g. to vote twice under another name).", expected: "InvalidProof" },
  { kind: "nonCanonicalNullifier", label: "Non-canonical input", description: "Nullifier limb ≥ the field modulus p (input validation).", expected: "rejected before verification" },
  { kind: "notInTree", label: "Voter not in the tree", description: "Unregistered secret proves membership of its own fake tree.", expected: "InvalidProof (root mismatch)" },
  { kind: "otherElection", label: "Other election's proof", description: "Valid ballot from a different registrar/tree of the same depth.", expected: "InvalidProof" },
  { kind: "otherDepth", label: "Wrong tree depth", description: "Valid ballot from an election with a different tree depth.", expected: "InvalidProof (shape)" },
  { kind: "replay", label: "Replay ballot", description: "Submit an already accepted ballot again.", expected: "DoubleVote", needsAccepted: true },
  { kind: "doubleVote", label: "Double vote", description: "An accepted voter proves again (fresh proof, other vote).", expected: "DoubleVote", needsAccepted: true },
];

export const BATCH_ATTACKS: AttackInfo<BatchAttack>[] = [
  { kind: "tamperedProof", label: "Tampered proof in ballot k", description: "One bit of ballot k's proof flipped.", expected: "job fails (InvalidChild)" },
  { kind: "wrongVote", label: "Ballot k claims another vote", description: "Ballot k's vote changed after proving (would skew the tally).", expected: "job fails (InvalidChild)" },
  { kind: "duplicate", label: "Duplicate ballot", description: "Ballot k replaced by a copy of ballot k−1 (same nullifier twice).", expected: "job fails (DuplicateNullifier / circuit distinctness)" },
  { kind: "otherElection", label: "Other election's ballot", description: "Ballot k replaced by a valid ballot from another election.", expected: "job fails (InvalidChild / root mismatch)" },
  { kind: "wrongRoot", label: "Wrong eligibility root", description: "Batch sent with another election's root.", expected: "job fails (InvalidChild)" },
  { kind: "missingBallot", label: "Missing ballot", description: "Send 2^depth − 1 ballots (ballot k dropped).", expected: "rejected by the API (wrong count)" },
];

export const RECEIPT_ATTACKS: AttackInfo<ReceiptAttack>[] = [
  { kind: "wrongVote", label: "Claim another vote", description: "Voter checks a different vote with their own valid path.", expected: "not in aggregate" },
  { kind: "corruptPath", label: "Corrupted path", description: "One sibling hash limb in the voter's path changed.", expected: "not in aggregate" },
  { kind: "otherPath", label: "Another voter's path", description: "Voter uses the next voter's receipt path.", expected: "not in aggregate" },
];
