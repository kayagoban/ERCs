---
eip: TBD
title: Block-Clock Signature Schedule
description: Message signatures whose keys are valid for fixed windows of block heights, committed to by one inscribed Merkle root.
author: Chuck Thomas (@kayagoban) <kayagoban@railjumper.com>
discussions-to: TBD
status: Draft
type: Standards Track
category: ERC
created: 2026-12-18
requires: 1271
---

## Abstract

This ERC specifies a signature-verification scheme for contract accounts in which message keys expire by block height. At deployment, one Merkle root is inscribed committing to the leaf hash of every message key the account will use: leaf *i* is the key whose signatures are valid during window *i*, where window *i* covers a fixed interval of block heights. A verifier checks four facts: that the named height is in the current window; that it lies within the account's ceiling; that ECDSA recovers the claimed key from a digest binding that height; and that the key is the leaf for the window the blob names (not merely a leaf of the tree), via a Merkle-Mountain-Range proof. The scheme fixes the digest construction, the window arithmetic, the ceiling, and the proof algebra.

## Motivation

ECDSA keys used today remain verifiable indefinitely. Signatures are public, so a key whose private half is recovered at any later time opens every account that ever signed with it, and every session, permit, or attestation it ever produced. Post-quantum signature schemes (see [ERC-8499](./erc-8499.md)) exist, and are far from free: an EVM-optimized hash-based verification such as SPHINCS- (nicocsgy, ethresear.ch, June 2026) costs on the order of 127,000 gas per signature, against 3,000 gas for the `ecrecover` precompile.

This ERC specifies message keys that expire by construction, so the set of signatures that remain verifiable is bounded by chain height rather than by user action. It is intended for logins, permits, attestations, and other message-signing flows over existing dapp infrastructure.

The specification assumes no backend, no update path, and no administrator key. Verification is performed against chain state and chain height.

This ERC governs signatures only. Authorization to move funds is out of scope; the scheme composes with any wallet. The composed reference implementation demonstrates the strongest composition: a wallet in which message keys grant no spending power, so a compromised message key from a closed window buys nothing (the verifier binds the key to its window; see Specification).

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

A compliant contract MUST implement the following interface:

```solidity
struct SerialBlob {
    uint64 height;         // the height the verifier's challenge named
    address serialKey;     // the leaf key that signed
    bytes signature;       // ECDSA (r,s,v) over the digest below
    uint256 leafNode;      // tree node position of this window's leaf
    uint256 width;         // leaf-count of the tree the proof was built on
    bytes32[] siblings;    // MMR proof: siblings up the mountain
    bytes32[] peaks;       // MMR proof: peak bagging for the root
}

/// @title Block-Clock Signature Schedule
interface ISerialSigner {
    /// @notice Chain height the schedule is anchored to: window 0 starts here.
    function deployHeight() external view returns (uint64);

    /// @notice Blocks one message key's signature stays usable.
    function validityWindow() external view returns (uint64);

    /// @notice The inscribed root committing to every message key address.
    function serialRoot() external view returns (bytes32);

    /// @notice Which schedule window covers a given chain height.
    function windowOf(uint64 height) external view returns (uint64);

    /// @notice The maximum distance, in blocks ahead of the current block,
    ///         at which a named height may lie: the ceiling. Chosen at
    ///         deployment as a constructor parameter; changeable only
    ///         through setMaxHeightAhead, whose authority check the
    ///         implementing wallet supplies. Read at verification, so a
    ///         change binds every blob presented afterward. 0 is legal
    ///         and strictest: only heights at or behind the current block.
    function maxHeightAhead() external view returns (uint64);

    /// @notice Lower (or raise) the ceiling. The implementing wallet
    ///         supplies the authority check (the same door that
    ///         authorizes spending); the standard fixes only the
    ///         semantics: single value, single act, read at verification.
    function setMaxHeightAhead(uint64 newMax) external;

    /// @notice The signed digest.
    function serialDigest(uint64 height, bytes32 message)
        external pure returns (bytes32);

    /// @notice Verify a message signature against the block-clock
    ///         schedule. MUST be view. Reverts on invalid. MUST verify:
    ///         (1) the blob's named height is in the CURRENT window and
    ///             is not more than maxHeightAhead() blocks ahead of the
    ///             current block;
    ///         (2) ECDSA recovery of serialDigest(height, message)
    ///         yields serialKey; (3) serialKey is THE leaf for the window
    ///         the blob names (not merely a leaf), by Merkle inclusion
    ///         against the inscribed root, with width self-checked
    ///         via width-in-root.
    function isValidSerialSignature(bytes32 message, SerialBlob calldata blob)
        external view returns (bool);
}
```

Implementations:

- `serialDigest` MUST be constructed exactly as:

  ```solidity
  keccak256(abi.encode("SerialSigner", height, message))
  ```

  `abi.encode` over fixed-size fields is REQUIRED (not `abi.encodePacked`): every field occupies one 32-byte slot, so the encoding is injective.

- `windowOf` MUST return `(height − deployHeight) / validityWindow`, truncating integer division.
- `isValidSerialSignature` MUST NOT write state.
- The tree's leaves MUST be `keccak256(abi.encode(address))` of each message key, in window order (the schedule's append order).
- `isValidSerialSignature` MUST require `serialKey` to be the leaf for the window the blob names: the proof MUST establish inclusion of the leaf at the index `windowOf(blob.height)`, not merely of any leaf of the tree. Without this binding a key from a closed window can sign a digest at the current height and verify; with it, a recovered key's window is the only window it can serve.
- `isValidSerialSignature` MUST reject a blob whose named height exceeds `block.number + maxHeightAhead()`. `maxHeightAhead` MUST be contract state, chosen at deployment as a constructor parameter, changeable only through `setMaxHeightAhead`, whose authority check MUST be the same as the authority that authorizes spending. The ceiling MUST be read at verification time, so that a change applies to every blob presented after it. 0 is a legal value and the strictest: only heights at or behind the current block verify. There is no disabled state.
- The ERC fixes no default ceiling. Implementations MAY choose a default (the constructor parameter) and MAY set it generously — of the order of 30 minutes of block production — knowing it can be tightened at any time; the reference implementation's own defaults are suggestions, not requirements.
- Tree extension (adding future keys as they are mined) MUST be performed by overwriting the inscribed root with a new root that commits to all previously committed keys plus the new ones. Implementations SHOULD compute the extension off-chain against the canonical construction below (callable free via `eth_call`), and install the finished root through a wallet-authorized transaction.

### Canonical root construction

All implementations of this ERC MUST construct the root that commits to the address list (the *schedule root*, `serialRoot` in the interface) at deployment and at every extension, using the following algorithm, and independent implementations MUST reproduce its output bit-for-bit. Stating the construction once keeps off-chain builders (plugins, relays, wallets of other vendors) and on-chain verifiers from diverging.

The tree is a Merkle Mountain Range: a list of hashes, each one a Merkle root ("peak") over a block of leaves, and the schedule root is the hash of those peaks in order. The library (wanseob/solidity-mmr, keccak256) defines `peakUpdate`, `peakMapToPeaks` and `peakBagging`; their names are the library's, and the steps below use them.

Given a current state `(root, width, peaks)` and a list of new addresses in window order:

1. If `width == 0`, set `root` to the canonical empty-tree root: `peakBagging(0, [])`.
2. Hash each address to its leaf value: `keccak256(abi.encode(address))`.
3. For each leaf in order: place it into the Merkle Mountain Range via `peakUpdate` (the library's fold algebra), incrementing `width` per leaf. If a complete mountain collapses the peak count, let it collapse.
4. Derive the new state as: `peaks = peakMapToPeaks(width, peakMap)` and `root = peakBagging(width, peaks)`.

The canonical empty-tree root is derived: implementations compute it with `peakBagging(0, [])` rather than hard-coding it.

A reference implementation of this construction as a Solidity `pure` function is provided in the companion repository as `SerialRootBuilder.sol`.

### Relation to ERC-1271

This ERC does not define a mapping to [ERC-1271](./eip-1271.md)'s `isValidSignature(address,bytes)`: that interface returns a time-independent yes/no, while schedule validity is time-dependent. Implementations MAY expose ERC-1271 with their own semantics; the semantics are out of scope here.

### The application-layer transport `serial_signPersonal`

A SerialBlob is returned through an application-layer method. Normative
shape:

```text
provider.request({ method: "serial_signPersonal", params: [message, height] })
```

- `message`: hex string or UTF-8 text.
- `height`: decimal number or string — the block height the signature
  speaks as of. The dapp SHOULD fetch it near signing time.

The wallet returns the ABI-encoded SerialBlob
`(uint64 height, address serialKey, bytes signature, uint256 leafNode,
uint256 width, bytes32[] siblings, bytes32[] peaks)` — suitable for
direct use as the `blob` argument of `isValidSerialSignature(bytes32
message, SerialBlob blob)`.

Normative wallet-behavior clauses:

1. The wallet MUST derive the window from the height
   (`windowOf(height)`) and sign with the key already folded into that
   window's leaf — never a key chosen by the dapp, never the wallet's
   spend key.
2. The wallet MUST enforce the ceiling (`height <= block.number +
   maxHeightAhead`) BEFORE any secure-element interaction, and MUST refuse
   heights below `deployHeight`.
3. The wallet SHOULD verify that its derived key for the window equals
   the key recorded in its schedule memory, and refuse on mismatch (a
   corrupted memory must produce a refusal, never a doomed blob).
4. The signature MUST be over `keccak256(abi.encode(TAG, height,
   keccak256(message)))` with no EIP-191 framing; implementations whose
   secure elements cannot sign raw digests MUST refuse the request with a
   legible message rather than substitute a framed signature.
5. The wallet SHOULD refuse to sign when its partial-proof recomputation
   disagrees with the stored peaks, and SHOULD maintain the schedule
   record (leaf data per window ordinal + peaks) locally; the chain stores
   only (serialRoot, width), so the ROOT IS NEVER AN INPUT TO SIGNING —
   it belongs to the verifier.

### `serial_signTypedData` — structured data (EIP-712 shape)

For structured data the wallet accepts the same payload a typed-data
consumer already holds — `{types, primaryType, domain, message}` — and
returns a SerialBlob over its EIP-712 hash:

```text
provider.request({ method: "serial_signTypedData", params: [typedData, height] })
```

- `typedData`: `{types, primaryType, domain, message}`, as for
  `eth_signTypedData_v4`. `primaryType` MAY be omitted; the wallet derives
  it from `types`.
- `height`: as for `serial_signPersonal`.

The wallet computes `hashTypedData = TypedDataEncoder.hash(domain, types,
message)` and signs the serial digest over it: `keccak256(abi.encode(TAG,
height, hashTypedData))` — the EIP-712 hash inside, the height beside it.
The returned blob is the same ABI-encoded SerialBlob, and is verified by
passing that same hash as the message:

```text
isValidSerialSignature(TypedDataEncoder.hash(domain, types, message), blob)
```

Wallet-behavior clauses (in addition to the `serial_signPersonal` clauses,
which apply unchanged):

6. The wallet MUST compute the EIP-712 hash (`TypedDataEncoder.hash(domain,
   types, message)`) itself from the payload, and sign the serial digest
   over it; the height is bound beside the hash.
7. The wallet SHOULD present the typed data's `primaryType`, `types`,
   `domain`, and `message` to the user before signing, rendered as data
   rather than markup.

### The partial-proof requirement

A conforming wallet needs, at signing time, the sibling path from window
*leafNode* up to its mountain summit — partial-tree state the chain does
not store. The accepted approach recomputes only the mountain containing
the signing leaf from the schedule record, walking down from the stored
peak, emitting siblings in the reference library's order; verify the
recomputed summit equals the stored peak before use. Reference
implementation: forge-pinned bit-for-bit against the reference MMR
library at 11 tree widths; ~40 hash rounds (~5 ms in browser JS) versus
~80 s for a whole-tree re-fold at 657k leaves. Alternative approaches
considered and rejected: eth_call computeRoot re-folding (an oracle
dependence at signing time) and full hash-array persistence (~40 MB per
year-horizon wallet).

The cost is a property of the naive recompute, not of the scheme; the
reference implementation reaches a sign under one second at four-year
width (2^21 leaves) with three techniques, none of which changes the
blob or the verification path:

- **Stored sub-summits.** The tree is mined in fixed power-of-two parts
  (2,048 leaves), and the artifact keeps each part's summit hash. At sign
  time the sibling sub-summits are read, not re-folded; only the one part
  that holds the signing leaf is hashed, and the sibling path above it is
  assembled from the stored summits. Stored sub-summit counts grow with
  the tree; the hashing at sign time does not.
- **Parallel fold of the leaf's part.** The leaf's own part is split into
  aligned slices and folded across workers, then stitched up arithmetically
  (`stitchSiblings`); the stitched path is sealed against the stored peak.
- **Arithmetic parent maps.** The reference MMR library's parent-of-node
  walk is arithmetic (a height test per level), not a position scan, so the
  seal costs one step per level regardless of the leaf's ordinal.

Measured in the reference implementation at 2^21 leaves: 620 ms click to
signed, of which the proof is 450 ms.
### The verification window (dapp guidance)

A returned blob is verifiable while `windowOf(blob.height) ==
windowOf(block.number)` and the ceiling holds. Dapps SHOULD verify
immediately after receipt; a "verify later" flow SHOULD present the
blob's mortality rather than retry a dead blob.

### Wallet schedule memory

Clause 5's "schedule record" is specified as **derivation-suffixed, not
materialized**: a conforming wallet NEED NOT store the address list, the
HD paths, or the leaf hashes. The schedule is fully determined by four
small values — the lane's extended public key (`stemXpub`, the hardened
stem), `width`, the `peaks` array, and `deployHeight` — because address
*w* is `stemXpub → deriveChild(0) → deriveChild(w)` and every leaf hash
is the canonical recipe applied to it. The record SHOULD additionally
carry the inscribed `serialRoot` (the staleness anchor for extensions).

Recommendations for conforming wallets:

- A wallet SHOULD keep the record near 1 KB regardless of schedule
  size. Rationale (measured in the reference implementation):
  the materialized address list for a one-year horizon at a 48-second
  window is ~657,000 entries (~138 MB as strings), which exceeds
  browser-extension storage quotas outright (10 MB in the reference
  platform) and costs ~12 s per full derivation to rebuild. The lean
  record fits any horizon; the address list fits none.
- A wallet MAY derive the signing key for window *w* on demand
  (two `deriveChild` steps, ~0.7–0.9 ms measured) rather than reading a
  stored list; the clause-3 agreement check then compares the derivation
  against the commitment via the summit check rather than a stored
  address.
- **Per-window proof bundles:** the sibling path and `leafNode` for
  window *w* are CONSTANT while the tree is unextended (extension is the
  only tree-mutating event). A wallet SHOULD compute a window's proof
  bundle at most once per window (precomputing it during the idle slack
  of the preceding window) and cache it; per-signature cost
  then reduces to digest + ECDSA + encoding (~1.5 ms measured). Rationale:
  the partial-proof rebuild cost scales with the size of the CONTAINING
  MOUNTAIN (measured 64 s for an early window's 524,288-leaf mountain at
  year horizon; 0.7 ms for the newest small mountain) — not with total
  schedule width — so per-window caching, not per-signature rebuilding,
  is the architecture that survives large schedules.
- **Integrity without the stored list:** because no address list is
  stored, the record's own consistency is anchored to the chain instead:
  the wallet SHOULD check `peakBagging(width, peaks) == serialRoot()`
  (one free `eth_call` plus a handful of local hashes) before signing,
  alongside the partial-proof summit check. Corruption of the record
  peaks or width is thereby detected against the commitment, not against
  a second local copy of itself. The clause-3 agreement check remains
  normative; with derivation-on-demand it becomes "the derived key is the
  one the proof commits to."
- Wallets that prefer materialized lists MAY keep them; this clause
  states that the standard does not require it, so that resource-
  constrained implementations (browser extensions, mobile) remain
  conformant at arbitrarily large horizons.

## Rationale

- **The block clock.** Block heights are monotonically increasing and require no transaction to advance. Anchoring validity windows to heights means no trusted timestamps. The verifier names the height in its challenge and bears the timing judgment; the contract judges only membership.
- **The ceiling is part of the schema.** Nothing in the schedule constrains how far ahead of the current block a verifier's challenge may name. A dishonest verifier can name a height far in the future, collect a signature over the digest binding that height, and wait: the signature is gathered today and verifies when the chain reaches the named window. The named height is therefore judged against `maxHeightAhead` at verification, and the parameter's value belongs to the wallet. There is a single value; changing it is one state update whose effect is read at verification time, so a blob presented after the update is judged by the new value.
- **Height inside the digest.** The signed digest binds the named height, so a blob from block N is not verifiable at a height other than N, independent of window arithmetic.
- **MMR rather than a static Merkle tree.** A Merkle Mountain Range allows appending future keys to an existing commitment without rebuilding it. Because appending happens off-chain against the canonical construction and installs via a single storage write, verification cost grows logarithmically with schedule size.
- **The signature carries its proof.** Verification requires no indexer, no event scan, and no off-chain state: the blob names the height, the key, and the proof, and the contract already holds the root. Third parties verify with one `view` call.
- **Why the construction itself is standardized.** `serialRoot` commits to a schedule. If two implementations built the same schedule differently, they would end up with different roots for the same keys, and a proof generated against one root could never verify against the other's commitment. The roots themselves must be built the same way for signatures to be portable from one implementation to another.

## Backwards Compatibility

No backward compatibility issues found. Verifiers interact with the account as with any contract; the signature blob is supplied through the application layer, not through transaction semantics.

## Reference Implementation

A reference implementation accompanies this ERC in the companion repository ([github.com/kayagoban/succession-contracts](https://github.com/kayagoban/succession-contracts)), which can be cloned and built with [Foundry](https://getfoundry.sh): `forge test` runs the full test suite covering the normative clauses of this specification (mortality semantics, digest canonicality, window-floor behavior, cross-era signature continuity).

- `SerialSigner.sol` is the abstract verification protocol: schedule state, window arithmetic, digest, blob verification. It contributes data and knowledge, no authority; whoever inherits it contributes the authority.
- `SerialRootBuilder.sol` is the canonical root construction as a `pure` function.
- `SuccessionWallet.sol` composes this ERC with [the companion wallet ERC](./erc-XXX-rotation-mandated-wallet.md) (the rotation-mandated wallet) at one address. The composed implementation demonstrates that message-signing authority and spending authority are independent compartments; neither specification requires the other.

## Security Considerations

**Mortality, not hardness.** This scheme does not resist key recovery; it expires the recovered key's usefulness. The threat it exists for is not only the quantum computer. A mathematical advance that recovers secp256k1 keys is a recovery means of the same kind, and the schedule answers it the same way. Long-lived secret keys are replaced by a queue of short-lived ones. An adversary who recovers a message key finds its window closed, provided the leaf binding is enforced and the ceiling holds: the key opens only the window it is the leaf for, and only while that window is current. Recovery of the phrase or root material backing the whole key queue remains fatal, as with any HD wallet.

**Harvest-persistence is bounded, not zero.** Signatures remain verifiable between their production and their window's close. The `validityWindow` parameter SHOULD be tuned so that a human can confirm a signature on a device; a wall-clock target on the order of tens of seconds is typical.

**The ceiling and the window are the whole security margin.** A signature's validity is the ceiling plus the window at its far end. If that span is longer than an adversary needs to recover the signing key, the signature is a harvested signature again: gathered now, cracked later, spent before the window closes. The published frontier for a 256-bit curve is minutes (see the reference implementation's security notes), not weeks; a ceiling at or beyond that frontier is a value at which the design's margin argument no longer applies. This ERC fixes no number (the frontier moves) and forbids no value: it states the consequence for whoever sets one. Implementations SHOULD state the same consequence beside their own default.

**Root overwrite is privileged.** Extension replaces the inscribed root wholesale. Whatever authority performs the overwrite can impersonate every future window. Implementations MUST gate root updates behind the same authority that authorizes spending, and SHOULD make the gate auditable. This ERC does not specify the gate; the wallet it composes with (or any inheritor) supplies it.

**Window timing on L2s and reorgs.** Windows are counted in blocks, and block production cadence varies by network. Deployment tooling SHOULD choose `validityWindow` per chain so the window holds the same wall-clock seconds everywhere. Heights during reorgs may shift membership across a window boundary; verifiers SHOULD name the height after finality where the application requires it.

**Reference-implementation testing.** The reference implementation includes property-based tests of the proof algebra: an honest-blob round-trip over randomized trees, a mutate-one-field-must-reject sweep across every blob field, window-boundary arithmetic, and ceiling-boundary checks (equality admits, +1 rejects, zero ceiling admits the current block only). The suite covers the verification methods a conformant verifier implements — blob validation, `windowOf`, and the root-construction reference — not the supporting library in the abstract; the library carries its own tests. The suite ships with the reference implementation.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
