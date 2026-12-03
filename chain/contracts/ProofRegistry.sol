// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title ProofRegistry
/// @notice Stores recursive aggregate voting proofs on-chain using SSTORE2.
///
/// The proof (~340 KB) does not fit in one contract, so it is split into "data contracts":
/// each one's runtime code is `0x00` (STOP, so calling it is a no-op) followed by up to
/// 24,575 proof bytes. This registry indexes those chunks by the aggregate's receipt root and,
/// at registration, reassembles them and checks size and keccak256, so a stored entry is
/// guaranteed to point at exactly the committed bytes.
///
/// Receipt root encoding: the aggregate's receipt commitment (a hash chain over the receipt roots
/// of all ballot groups), 8 BabyBear u32 limbs, big-endian, concatenated into a bytes32
/// (identical to the hex in `proofs/aggregate-<hex>.bin`).
contract ProofRegistry {
    /// Length of the aggregate public statement (`agg_pv::LEN`): [initial state (22),
    /// final state (22), ballot count].
    uint256 public constant STATEMENT_LEN = 45;
    /// `agg_pv::FINAL + agg_pv::ACC`: the receipt commitment limbs live at statement[36..44].
    uint256 public constant RECEIPT_ROOT_AT = 36;
    /// BabyBear modulus; every statement limb must be canonical (< P).
    uint32 public constant BABYBEAR_P = 2013265921;

    struct Entry {
        address submitter;
        uint64 storedAt;
        uint32 size;
        bool hasStatement;
        bytes32 dataHash;
        address[] chunks;
        uint32[45] statement;
    }

    mapping(bytes32 => Entry) internal entries;
    bytes32[] public roots;

    event ProofStored(
        bytes32 indexed receiptRoot, bytes32 dataHash, uint32 size, uint256 chunkCount, address indexed submitter
    );

    error ZeroRoot();
    error AlreadyRegistered(bytes32 root);
    error NotRegistered(bytes32 root);
    error NoChunks();
    error BadChunk(uint256 index, address chunk);
    error SizeMismatch(uint256 actual, uint32 expected);
    error HashMismatch(bytes32 actual, bytes32 expected);
    error NonCanonical(uint256 index, uint32 value);
    error StatementRootMismatch(bytes32 statementRoot, bytes32 root);

    /// Register a proof whose chunks are already deployed.
    function register(
        bytes32 root,
        address[] calldata chunks,
        uint32 size,
        bytes32 dataHash,
        uint32[45] calldata statement,
        bool hasStatement
    ) external {
        if (root == bytes32(0)) revert ZeroRoot();
        if (entries[root].storedAt != 0) revert AlreadyRegistered(root);
        if (chunks.length == 0) revert NoChunks();

        if (hasStatement) {
            for (uint256 i = 0; i < STATEMENT_LEN; i++) {
                if (statement[i] >= BABYBEAR_P) revert NonCanonical(i, statement[i]);
            }
            bytes32 sr = statementRoot(statement);
            if (sr != root) revert StatementRootMismatch(sr, root);
        }

        bytes memory data = _concat(chunks);
        if (data.length != size) revert SizeMismatch(data.length, size);
        bytes32 h = keccak256(data);
        if (h != dataHash) revert HashMismatch(h, dataHash);

        Entry storage e = entries[root];
        e.submitter = msg.sender;
        e.storedAt = uint64(block.timestamp);
        e.size = size;
        e.hasStatement = hasStatement;
        e.dataHash = dataHash;
        e.chunks = chunks;
        if (hasStatement) e.statement = statement;
        roots.push(root);

        emit ProofStored(root, dataHash, size, chunks.length, msg.sender);
    }

    /// Reassemble the stored proof bytes.
    function read(bytes32 root) external view returns (bytes memory) {
        Entry storage e = entries[root];
        if (e.storedAt == 0) revert NotRegistered(root);
        return _concat(e.chunks);
    }

    function getEntry(bytes32 root)
        external
        view
        returns (
            address submitter,
            uint64 storedAt,
            uint32 size,
            bool hasStatement,
            bytes32 dataHash,
            address[] memory chunks,
            uint32[45] memory statement
        )
    {
        Entry storage e = entries[root];
        if (e.storedAt == 0) revert NotRegistered(root);
        return (e.submitter, e.storedAt, e.size, e.hasStatement, e.dataHash, e.chunks, e.statement);
    }

    function isRegistered(bytes32 root) external view returns (bool) {
        return entries[root].storedAt != 0;
    }

    function rootCount() external view returns (uint256) {
        return roots.length;
    }

    /// Pack statement[36..44] big-endian into a bytes32.
    function statementRoot(uint32[45] calldata statement) public pure returns (bytes32) {
        uint256 acc;
        for (uint256 i = 0; i < 8; i++) {
            acc = (acc << 32) | statement[RECEIPT_ROOT_AT + i];
        }
        return bytes32(acc);
    }

    /// Concatenate the data of SSTORE2 chunks (code minus the leading STOP byte).
    function _concat(address[] memory chunks) internal view returns (bytes memory out) {
        uint256 total;
        for (uint256 i = 0; i < chunks.length; i++) {
            address c = chunks[i];
            uint256 codeSize = c.code.length;
            uint8 first;
            assembly {
                extcodecopy(c, 0, 0, 1)
                first := byte(0, mload(0))
                mstore(0, 0)
            }
            if (codeSize < 2 || first != 0) revert BadChunk(i, c);
            total += codeSize - 1;
        }
        out = new bytes(total);
        uint256 off;
        for (uint256 i = 0; i < chunks.length; i++) {
            address c = chunks[i];
            uint256 len = c.code.length - 1;
            assembly {
                extcodecopy(c, add(add(out, 32), off), 1, len)
            }
            off += len;
        }
    }
}
