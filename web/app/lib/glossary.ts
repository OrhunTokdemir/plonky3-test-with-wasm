// Plain-language definitions, shown on hover/tap (<Term>), in the glossary panel and the HTML report.

export const GLOSSARY = {
  voterList: { term: "Voter list (Merkle tree)", def: "All registered voters, stored as a hash tree. Each voter is one leaf; the tree has 2^depth leaves." },
  root: { term: "Merkle root", def: "One 256-bit fingerprint of the whole voter list. Changing any voter changes the root." },
  leaf: { term: "Leaf", def: "A voter's entry in the list: the hash H(secret) of a secret only that voter knows." },
  signedRoot: { term: "Signed root", def: "The registrar signs (election id, tree depth, root) with ML-DSA-65, a post-quantum signature, so nobody can swap the voter list." },
  registrarKey: { term: "Registrar key", def: "The registrar's ML-DSA-65 public key. It travels in the election package; a voter's device only trusts it if its fingerprint matches the published one." },
  fingerprint: { term: "Key fingerprint", def: "SHA-256 of the registrar's public key, published on a channel voters trust (e.g. the official election website). It is how a voter knows the voter list really comes from the registrar." },
  electionPackage: { term: "Election package", def: "What a voter's device receives before voting: election id, tree depth, Merkle root, the registrar's signature and key, plus the voter's own secret and Merkle path. The device checks it before proving." },
  ballotProof: { term: "Ballot proof (STARK)", def: "A zero-knowledge proof made in the voter's browser: 'my leaf is in the signed list, and this nullifier and vote belong to me'. It reveals nothing else." },
  nullifier: { term: "Nullifier", def: "H(secret, election id): a voter's one-time tag. Same voter, same election → same nullifier, so a second vote is detected without revealing who voted." },
  ballotBox: { term: "Ballot box", def: "Checks each incoming ballot proof, refuses a nullifier it has already seen, and keeps the running tally." },
  aggregate: { term: "Aggregate proof", def: "Made on the server: ballots are sorted by nullifier and split into groups of at most 32; each group proof verifies its ballot proofs inside a recursive circuit, and the group proofs are merged pairwise into one. It states the voter-list root, election id, ballot count, receipt commitment and tally." },
  group: { term: "Group proof", def: "One recursive proof over up to 32 ballots with sorted, strictly increasing nullifiers. Its statement says where the next group's nullifiers must start, so linked groups prove there is no double vote anywhere." },
  merge: { term: "Merge", def: "A recursive proof that checks two group (or merge) proofs and that the first one ends exactly where the second one starts. Repeated until one proof is left." },
  verifierKey: { term: "Verifier key", def: "Derived independently from the circuit description. Anyone can rebuild it and check the aggregate without trusting the server." },
  receipt: { term: "Receipt", def: "A voter's Merkle path in their group, plus the group number. It proves their own (nullifier, vote) is under that group's receipt root, which the published group roots tie to the proof. Shows nothing about other voters." },
  receiptRoot: { term: "Receipt root", def: "Fingerprint of the (nullifier, vote) pairs of one group. The proof fixes the receipt commitment, a hash chain over all group receipt roots." },
  tally: { term: "Tally", def: "Votes per candidate (3 candidates). The aggregate proves it is the sum of the counted ballots." },
  precheck: { term: "Pre-check vs circuit", def: "The server first verifies every ballot natively (fast pre-check). The recursive circuit checks everything again; tests can skip the pre-check to prove the circuit alone also rejects bad input." },
  depth: { term: "Tree depth", def: "Number of levels of the voter tree: depth d gives 2^d voters. It is signed with the root; proofs for one depth never verify for another." },
} as const;

export type TermKey = keyof typeof GLOSSARY;
