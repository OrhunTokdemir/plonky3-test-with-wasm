// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ProofRegistry} from "../contracts/ProofRegistry.sol";

/// Dependency-free tests (no forge-std): failures are plain reverts/requires.
contract ProofRegistryTest {
    uint256 constant MAX_CHUNK = 24575;
    ProofRegistry reg;

    function setUp() public {
        reg = new ProofRegistry();
    }

    // ---- helpers ----

    /// Same initcode the Rust tool builds: PUSH2 len; DUP1; PUSH1 0x0a; RETURNDATASIZE;
    /// CODECOPY; RETURNDATASIZE; RETURN; then runtime = 0x00 ++ data.
    function deployChunk(bytes memory data) internal returns (address a) {
        uint256 n = data.length + 1;
        bytes memory init = abi.encodePacked(hex"61", uint16(n), hex"80600a3d393df300", data);
        assembly {
            a := create(0, add(init, 32), mload(init))
        }
        require(a != address(0), "chunk deploy failed");
    }

    function pseudo(uint256 len, uint256 seed) internal pure returns (bytes memory b) {
        b = new bytes(len);
        bytes32 h = keccak256(abi.encode(seed));
        for (uint256 i = 0; i < len; i++) {
            if (i % 32 == 0) h = keccak256(abi.encode(h));
            b[i] = h[i % 32];
        }
    }

    function store(bytes memory data) internal returns (address[] memory chunks) {
        uint256 n = (data.length + MAX_CHUNK - 1) / MAX_CHUNK;
        chunks = new address[](n);
        for (uint256 i = 0; i < n; i++) {
            uint256 start = i * MAX_CHUNK;
            uint256 end = start + MAX_CHUNK > data.length ? data.length : start + MAX_CHUNK;
            bytes memory part = new bytes(end - start);
            for (uint256 j = 0; j < part.length; j++) part[j] = data[start + j];
            chunks[i] = deployChunk(part);
        }
    }

    function statementFor(bytes32 root) internal pure returns (uint32[45] memory s) {
        // Final state at 22: key[2], eligibility root[8] at 24, election id at 32, tally[3] at 33,
        // receipt commitment[8] at 36; ballot count at 44.
        s[24] = 1;
        s[32] = 42; // election id
        s[33] = 3;
        s[34] = 5;
        s[35] = 0;
        for (uint256 i = 0; i < 8; i++) {
            s[36 + i] = uint32(uint256(root) >> (32 * (7 - i)));
        }
        s[44] = 8;
    }

    bytes32 constant ROOT = 0x17acfb1d10c835bb1b8b005e618e066f5b0792b64526674b1a36561f7400f697;
    uint32[45] empty;

    // ---- tests ----

    function testRoundTripMultiChunk() public {
        bytes memory data = pseudo(60000, 1); // 3 chunks, last one partial
        address[] memory chunks = store(data);
        require(chunks.length == 3, "chunk count");
        reg.register(ROOT, chunks, uint32(data.length), keccak256(data), statementFor(ROOT), true);
        require(keccak256(reg.read(ROOT)) == keccak256(data), "read mismatch");
        (,, uint32 size, bool hasS, bytes32 h, address[] memory got, uint32[45] memory s) = reg.getEntry(ROOT);
        require(size == data.length && hasS && h == keccak256(data) && got.length == 3, "entry");
        require(s[32] == 42, "statement");
        require(reg.isRegistered(ROOT) && reg.rootCount() == 1, "index");
    }

    function testWithoutStatement() public {
        bytes memory data = pseudo(1000, 2);
        address[] memory chunks = store(data);
        reg.register(ROOT, chunks, 1000, keccak256(data), empty, false);
        require(keccak256(reg.read(ROOT)) == keccak256(data), "read mismatch");
    }

    function testWrongHashReverts() public {
        bytes memory data = pseudo(1000, 3);
        address[] memory chunks = store(data);
        try reg.register(ROOT, chunks, 1000, bytes32(uint256(1)), empty, false) {
            revert("expected revert");
        } catch (bytes memory err) {
            require(bytes4(err) == ProofRegistry.HashMismatch.selector, "wrong error");
        }
    }

    function testWrongSizeReverts() public {
        bytes memory data = pseudo(1000, 4);
        address[] memory chunks = store(data);
        try reg.register(ROOT, chunks, 999, keccak256(data), empty, false) {
            revert("expected revert");
        } catch (bytes memory err) {
            require(bytes4(err) == ProofRegistry.SizeMismatch.selector, "wrong error");
        }
    }

    function testDuplicateRootReverts() public {
        bytes memory data = pseudo(1000, 5);
        address[] memory chunks = store(data);
        reg.register(ROOT, chunks, 1000, keccak256(data), empty, false);
        try reg.register(ROOT, chunks, 1000, keccak256(data), empty, false) {
            revert("expected revert");
        } catch (bytes memory err) {
            require(bytes4(err) == ProofRegistry.AlreadyRegistered.selector, "wrong error");
        }
    }

    function testStatementRootMismatchReverts() public {
        bytes memory data = pseudo(1000, 6);
        address[] memory chunks = store(data);
        uint32[45] memory s = statementFor(bytes32(uint256(ROOT) ^ 1));
        try reg.register(ROOT, chunks, 1000, keccak256(data), s, true) {
            revert("expected revert");
        } catch (bytes memory err) {
            require(bytes4(err) == ProofRegistry.StatementRootMismatch.selector, "wrong error");
        }
    }

    function testNonCanonicalStatementReverts() public {
        bytes memory data = pseudo(1000, 7);
        address[] memory chunks = store(data);
        uint32[45] memory s = statementFor(ROOT);
        s[33] = 2013265921;
        try reg.register(ROOT, chunks, 1000, keccak256(data), s, true) {
            revert("expected revert");
        } catch (bytes memory err) {
            require(bytes4(err) == ProofRegistry.NonCanonical.selector, "wrong error");
        }
    }

    function testNonDataContractReverts() public {
        bytes memory data = pseudo(1000, 8);
        address[] memory chunks = store(data);
        chunks[0] = address(reg); // real code, does not start with STOP
        try reg.register(ROOT, chunks, 1000, keccak256(data), empty, false) {
            revert("expected revert");
        } catch (bytes memory err) {
            require(bytes4(err) == ProofRegistry.BadChunk.selector, "wrong error");
        }
    }

    function testReadUnknownReverts() public view {
        try reg.read(ROOT) {
            revert("expected revert");
        } catch (bytes memory err) {
            require(bytes4(err) == ProofRegistry.NotRegistered.selector, "wrong error");
        }
    }

    /// Full-size proof (~346 KB, 15 chunks): registration gas incl. on-chain keccak.
    function testFullSizeProof() public {
        bytes memory data = pseudo(345816, 9);
        address[] memory chunks = store(data);
        require(chunks.length == 15, "chunk count");
        uint256 g = gasleft();
        reg.register(ROOT, chunks, uint32(data.length), keccak256(data), statementFor(ROOT), true);
        g -= gasleft();
        require(g < 3_000_000, "register too expensive");
        require(keccak256(reg.read(ROOT)) == keccak256(data), "read mismatch");
    }
}
