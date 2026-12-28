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

Post-quantum signature schemes (see [ERC-8499](./erc-8499.md)) exist, but are expensive in gas terms: an EVM-optimized hash-based verification such as SPHINCS- (nicocsgy, ethresear.ch, June 2026) costs on the order of 127,000 gas per signature, against 3,000 gas for the `ecrecover` precompile.  The strategy here is to create messages whose signature is valid only during a specified window of blocks.

This ERC specifies message keys that expire by construction, so the set of signatures that remain verifiable is bounded by chain height rather than by user action. It is intended for logins, permits, attestations, and other message-signing flows over existing dapp infrastructure.

Verification is performed against chain state and chain height.

This ERC governs signatures only. Authorization to move funds is out of scope; the scheme composes with any wallet.  The composed reference implementation demonstrates the strongest composition: where message signing keys are a different set of disposable keys than the also-disposable transaction signing keys.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

### Terms

A **schedule** is one account's fixed set of message keys and the rules
that give each of them a lifetime. Its parts:

- **window** — a fixed interval of block heights: window *w* covers
  `[deployHeight + w·validityWindow, deployHeight + (w+1)·validityWindow)`.
  `windowOf(height)` names the window a height falls in.
- **deployHeight** — the block at which the schedule is anchored; window 0
  starts there.
- **validityWindow** — the number of blocks one window spans.
- **leaf** — one message key, recorded as the address of its public key.
  The schedule is an ordered list of leaves: leaf *i* is the key whose
  signatures are valid during window *i*. A leaf's hash is
  `keccak256(abi.encode(address))`.
- **serialKey** — the leaf a blob names: the key that signed.
- **tree** — the Merkle Mountain Range over the leaves, in window order:
  a list of hashes, each a Merkle root (**peak**) over a block of leaves
  (a **mountain**). The peaks in order are the tree's summary; every proof
  is a path from a leaf to a peak.
- **width** — the number of leaves: how many windows the schedule covers.
  `width` is the tree's leaf count; window *w* exists iff `w < width`.
- **serialRoot** — the inscribed commitment to every leaf: the hash of the
  peaks in order.
- **ceiling** — `maxHeightAhead`, the furthest a named height may lie
  ahead of the current block: `height <= block.number + maxHeightAhead`.
- **leafNode** — the leaf's node position in the tree. Positions are
  **1-based**, the numbering of the wanseob/solidity-mmr dialect that this
  ERC's Merkle Mountain Range proof follows (positions 1, 2, ... are nodes;
  a parent sits above its children, so the child arithmetic is one
  subtraction). Window *w* of the schedule is 0-based, as `windowOf` returns
  it; window *w*'s leaf sits at the node position of ordinal *w + 1*.
- **siblings** — the sibling hashes along the path from the leaf to its
  peak (the proof's path).
- **peaks** — the tree's peaks, as above, carried in the proof.
- **SerialBlob** (the **blob**) — the signed object a wallet returns: the
  named `height`, `serialKey`, the `signature`, and the proof (`leafNode`,
  `width`, `siblings`, `peaks`).
- **serialDigest** — the digest the signature is over:
  `keccak256(abi.encode("SerialSigner", height, message))`.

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

All implementations of this ERC MUST construct the root that commits to
the address list (the *schedule root*, `serialRoot` in the interface) at
deployment and at every extension, and independent implementations MUST
reproduce its output bit-for-bit. Stating the construction once keeps
off-chain builders (plugins, relays, wallets of other vendors) and on-chain
verifiers from diverging.

The tree is a Merkle Mountain Range: a list of hashes, each one a Merkle
root (a *peak*) over a block of leaves, and the schedule root is the hash of
those peaks in order. The construction is the wanseob/solidity-mmr dialect
with keccak256 as the hash; node positions are 1-based (see *leafNode* in
Terms).

Given a current state `(root, width, peaks)` and a list of new addresses in
window order:

1. If `width == 0`, set `root` to the canonical empty-tree root, the hash of
   the empty range: `keccak256(abi.encode(uint256(0), keccak256(abi.encode(uint256(0))))`.
2. Hash each address to its leaf value: `keccak256(abi.encode(address))`.
3. Fold each leaf into the range in window order, incrementing `width` per
   leaf: a leaf joins the rightmost mountain; when a mountain completes, it
   collapses into its parent peak. If a complete mountain collapses the
   peak count, let it collapse.
4. Derive the new state: `peaks` are the mountains' summits in order, and
   `root` is the hash of `width` and the peaks in order (the dialect's peak
   bagging). A leaf's node position is 1-based in the dialect's node
   numbering (see *leafNode* in Terms).

The canonical empty-tree root is the hash of the empty range, as in step 1.

### Relation to ERC-1271

This ERC does not define a mapping to [ERC-1271](./eip-1271.md)'s `isValidSignature(address,bytes)`: that interface returns a time-independent yes/no, while schedule validity is time-dependent. Implementations MAY expose ERC-1271 with their own semantics; the semantics are out of scope here.

### The schedule record

Clause 5's schedule record is the wallet's local copy of the schedule. It
holds what the wallet must know before it can sign and prove; without it
the wallet has only the chain's `(serialRoot, width)` and cannot produce a
blob.

**What the wallet derives, in order.**

1. **Lane.** The schedule's keys are the leaf keys of one HD derivation
   lane — a path from the wallet's root. It MUST NOT be a common lane
   (such as the BIP-44 account path, whose public keys are widely exposed
   on-chain through ordinary use); it SHOULD be an out-of-the-ordinary
   lane unlikely to have been used elsewhere. The reference
   implementation's lane `m/44'/60'/23571113'/0/i` MAY be used.
2. **Stem xpub.** The extended public key at the lane's hardened stem.
   Every key is derived from it and an index alone: a schedule key is the
   stem's child at its index. It is derived at the hardened segment so
   the schedule can be mined and proven without the seed; it cannot
   spend.
3. **Leaf.** One key of the lane, at index *i*: the address whose leaf hash
   is `keccak256(abi.encode(address))`, folded with its position (see the
   canonical root construction). Leaf *i* is window *i*'s key — a leaf
   index is a window index.
4. **Width.** The number of leaves: how many windows the schedule covers.
   Window *w* exists iff *w* is less than the width; the tree's leaf count
   is the width.
5. **Peaks.** The Merkle Mountain Range's peaks: the summits of the
   mountains the range is built of, in order. They are all that remains of
   the tree above the leaves; every proof is a path to a peak.
6. **Serial root.** The inscribed commitment to every leaf, the hash of
   the peaks in order (the peak bagging of the canonical root
   construction).
7. **Deploy height.** The block at which the schedule is anchored; window
   *w* covers the interval from the deploy height plus *w* windows to the
   next. It is the chain's own value, read from the wallet.

The record holds steps 2 through 7 — the stem xpub, the width, the peaks,
the serial root, the deploy height, with the lane's path. It is
derivation-based, not materialized: a conforming wallet NEED NOT store the
address list, the HD paths, or the leaf hashes — the schedule is fully
determined by the values above, and the leaf at index *w* (step 3) is
re-derived when needed (~0.7–0.9 ms measured for two derivation steps).
The record SHOULD carry the serial root as well, as the anchor against the
chain's current value.

**What the wallet derives at signing**, from the record: the window, the
key, the proof.

- **Window.** The index the blob names: the height, less the deploy
  height, divided by the window length — the leaf at that index is the
  key.
- **Signing key.** The leaf called by the window, derived from the stem
  xpub.
- **The proof.** The path from the signing key's leaf to a peak, the
  leaf's node position (1-based), and the peaks. A window's proof bundle
  is constant while the tree is unextended (extension is the only
  tree-mutating event), so a wallet SHOULD compute it at most once per
  window and cache it.

Recommendations for conforming wallets:

- A wallet SHOULD keep the record near 1 KB regardless of schedule size:
  the lean record fits any horizon; a materialized list does not. At a
  one-year horizon and a 48-second window the list is ~657,000 entries
  (~138 MB as strings), exceeding browser-extension storage quotas
  outright (10 MB in the reference platform) and costing ~12 s per full
  derivation to rebuild.
- A wallet MAY derive the signing key for window *w* on demand rather
  than reading a stored list; the clause-3 agreement check then becomes:
  the derived key is the one the proof commits to.
- A proof built by recomputing the containing mountain costs time that
  grows with the mountain's size, not the schedule's width — so caching
  per window, not rebuilding per signature, is the architecture that
  survives large schedules. The stored sub-summits of the fast path make
  the rebuild cheap; either way the requirement is the same: the proof
  must agree with the record's peaks.
- **Anchoring without the stored list:** because no address list is
  stored, the record's consistency is checked against the chain: the
  wallet SHOULD check that the hash of the width and the peaks equals the
  chain's serial root (one free `eth_call` plus a handful of local hashes)
  before signing, alongside the proof's summit check. Corruption of the
  record's peaks or width is thereby detected against the commitment, not
  against a second local copy of itself.
- Wallets that prefer materialized lists MAY keep them; this clause
  states that the standard does not require it, so that
  resource-constrained implementations (browser extensions, mobile)
  remain conformant at arbitrarily large horizons.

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
4. The wallet MUST return a blob the verifier accepts for the request's
   message: signed by the window's key over the schedule's digest for that
   height and message, with that window's proof. It MUST NOT return a
   signature over any other digest (no EIP-191 framing, no other
   construction), and if it cannot produce a conforming blob it MUST
   refuse with a legible error.
5. The wallet SHOULD keep the schedule record locally and SHOULD refuse
   to sign unless the proof it returns agrees with the record's peaks and
   the record agrees with the wallet's live `serialRoot`. Because the
   chain stores only `(serialRoot, width)`, the record may be the lean
   form — the lane's `stemXpub`, `width`, `peaks`, `deployHeight`, and
   `serialRoot` — which requires no stored leaf addresses and fits any
   schedule size; a wallet MAY keep a materialized list instead. The
   wallet SHOULD sign by whatever means the platform allows: the proof
   need not recompute the mountain, and the computation MAY be parallel
   where the platform can do it.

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

The proof must establish the leaf's path to a peak: the siblings, the
leaf's node position, and the peaks. The chain stores no partial-tree
state, so a wallet produces them from its schedule record (the record is
sufficient — see *The schedule record*). The proof must agree with the
record's peaks: a wallet SHOULD refuse to sign if its recomputation
disagrees with them. Anything beyond that — the method, the storage, the
trade-offs — is the implementation's choice.

### The verification window (dapp guidance)

A returned blob is verifiable while `windowOf(blob.height) ==
windowOf(block.number)` and the ceiling holds. Dapps SHOULD verify
immediately after receipt; a "verify later" flow SHOULD present the
blob's mortality rather than retry a dead blob.

## Rationale

- **The block clock.** Block heights are monotonically increasing and require no transaction to advance. Anchoring validity windows to heights means no trusted timestamps. The verifier names the height in its challenge and bears the timing judgment; the contract judges only membership.
- **The ceiling is part of the schema.** Nothing in the schedule constrains how far ahead of the current block a verifier's challenge may name. A dishonest verifier can name a height far in the future, collect a signature over the digest binding that height, and wait: the signature is gathered today and verifies when the chain reaches the named window. The named height is therefore judged against `maxHeightAhead` at verification, and the parameter's value belongs to the wallet. There is a single value; changing it is one state update whose effect is read at verification time, so a blob presented after the update is judged by the new value.
- **Height inside the digest.** The signed digest binds the named height, so a blob from block N is not verifiable at a height other than N, independent of window arithmetic.
- **MMR rather than a static Merkle tree.** A Merkle Mountain Range allows appending future keys to an existing commitment without rebuilding it. Because appending happens off-chain against the canonical construction and installs via a single storage write, verification cost grows logarithmically with schedule size.
- **The signature carries its proof.** Verification requires no indexer, no event scan, and no off-chain state: the blob names the height, the key, and the proof, and the contract already holds the root. Third parties verify with one `view` call.
- **The MMR is efficient where it counts.** A proof is a sibling path up one mountain, not a walk over the schedule; the record a wallet keeps is the stem extended key, the width, the peaks and the deployed height, not a list of keys; signing needs one partial fold of the mountain that holds the window's leaf, not a rebuild of the tree. The schedule can be extended by appending leaves against the canonical construction, and each extension costs one storage write.
- **Why the construction itself is standardized.** `serialRoot` commits to a schedule. If two implementations built the same schedule differently, they would end up with different roots for the same keys, and a proof generated against one root could never verify against the other's commitment. The roots themselves must be built the same way for signatures to be portable from one implementation to another.

## Backwards Compatibility

No backward compatibility issues found. Verifiers interact with the account as with any contract; the signature blob is supplied through the application layer, not through transaction semantics.

## Reference Implementation

A reference implementation accompanies this ERC in the companion repository ([github.com/kayagoban/succession-contracts](https://github.com/kayagoban/succession-contracts)), which can be cloned and built with [Foundry](https://getfoundry.sh): `forge test` runs the full test suite covering the normative clauses of this specification (mortality semantics, digest canonicality, window-floor behavior, cross-era signature continuity).

- `SerialSigner.sol` is the abstract verification protocol: schedule state, window arithmetic, digest, blob verification. It contributes data and knowledge, no authority; whoever inherits it contributes the authority.
- `SerialRootBuilder.sol` is the canonical root construction as a `pure` function.
- `SuccessionWallet.sol` composes this ERC with [the companion wallet ERC](./erc-XXX-rotation-mandated-wallet.md) (the rotation-mandated wallet) at one address. The composed implementation demonstrates that message-signing authority and spending authority are independent compartments; neither specification requires the other.

To try the scheme end to end, a browser extension is the reference client:
[github.com/kayagoban/succession-plugin](https://github.com/kayagoban/succession-plugin)
(Chrome/Firefox, MV3). It deploys a wallet, mines a schedule, and signs
messages through this ERC's pipeline, over the protocol core in
[succession-library-js](https://github.com/kayagoban/succession-library-js).
It runs on Sepolia; load it unpacked from `dist/` after `npm install` and
`npm run build` (see its README).

The Merkle Mountain Range dialect this ERC fixes is
[wanseob/solidity-mmr](https://github.com/wanseob/solidity-mmr)'s, with
keccak256. [mmr-js](https://github.com/kayagoban/mmr-js) is a bit-for-bit
JavaScript port, pinned to the Solidity library by forge-exported test
vectors (11 tree widths): `peakBagging` (the root fold), `peakUpdate` and
`peakMapToPeaks` (the fold algebra), `getLeafIndex`, `getPeakIndexes`
(positions), `hashLeaf` and `hashBranch` (hashing), `partialMountain` and
`climbUpFromLeaf` (the proof builder and its self-check).

### The partial proof in the reference implementation

The reference implementation recomputes only the mountain containing the
signing leaf from the record, walking down from its peak and verifying the
recomputed summit equals the stored peak before use; it is forge-pinned
bit-for-bit against the reference MMR library at 11 tree widths.

It reaches a sign under one second at four-year width (2^21 leaves) with
three techniques, none of which changes the blob or the verification path:

- **Stored sub-summits.** The tree is mined in fixed power-of-two parts
  (2,048 leaves), and the artifact keeps each part's summit hash. At sign
  time the sibling sub-summits are read, not re-folded; only the one part
  that holds the signing leaf is hashed, and the sibling path above it is
  assembled from the stored summits.
- **Parallel fold of the leaf's part.** The leaf's own part is split into
  aligned slices and folded across workers, then stitched up arithmetically
  (`stitchSiblings`); the stitched path is sealed against the stored peak.
- **Arithmetic parent maps.** The parent-of-node walk is arithmetic (a
  height test per level), not a position scan, so the seal costs one step
  per level regardless of the leaf's ordinal.

Measured at 2^21 leaves: 620 ms click to signed, of which the proof is
450 ms. For comparison, the naive whole-tree re-fold is ~80 s at 657k
leaves against ~40 hash rounds (~5 ms) for the recompute above.
Alternative approaches considered and rejected: recomputing the root by
`eth_call` (an oracle dependence at signing time) and keeping the whole
hash array (~40 MB per year-horizon wallet).

The signing step on a separate device — a hardware wallet that holds the
seed and is asked for one signature — is specified in a companion draft,
[serial-signing-device](https://github.com/kayagoban/serial-signing-device):
the device is given the derivation path, the height, the message and the
digest, recomputes `keccak256(abi.encode("SerialSigner", height, message))`
before signing, and refuses any digest that does not match. The host does
everything else: the window arithmetic, the proof, the digest and the blob.

## Test Cases

The reference implementation's suite is at [github.com/kayagoban/succession-contracts](https://github.com/kayagoban/succession-contracts) (`test/`, run with `forge test`), and covers the clauses of this specification:

- `SerialSignerFuzz.t.sol` — property-based tests of the proof algebra: an honest-blob round-trip over randomized trees, a mutate-one-field-must-reject sweep across every blob field, window-boundary arithmetic, and ceiling-boundary checks (equality admits, +1 rejects, zero ceiling admits the current block only).
- The window and digest twins (`windowOf`, `serialDigest`) are pinned byte-for-byte against the contract from the JavaScript side by the library's tests: [github.com/kayagoban/succession-library-js](https://github.com/kayagoban/succession-library-js) (`test/`).
- The MMR dialect is pinned against the Solidity library by forge-exported test vectors at eleven tree widths: [github.com/kayagoban/mmr-js](https://github.com/kayagoban/mmr-js) (`test/`).

## Security Considerations

**Key recovery is out of scope; the schedule limits what a recovered key buys.** This scheme does not make keys harder to recover. It makes a recovered key useful for less time. The threat is not only the quantum computer: an advance that recovers secp256k1 keys is the same kind of event, and the schedule answers it the same way. A secret key lives for one window and is then replaced by the next one in the queue. An adversary who recovers a message key finds its window closed, as long as the leaf binding is enforced and the ceiling holds: the key opens the window it is the leaf for, and only while that window is current. Recovery of the phrase or the root material behind the whole queue is fatal, as it is for any HD wallet.

**Signatures stay verifiable until their window closes.** A signature is valid from the moment it is produced until the end of the window named by its height. That interval is the exposure. `validityWindow` SHOULD be tuned so a human can confirm a signature on a device; a wall-clock target on the order of tens of seconds is typical.

**The ceiling and the window bound the exposure.** A signature stays valid for the ceiling plus the window at its far end. If that span is longer than an adversary needs to recover the signing key, a signature gathered now can be cracked later and still verify before the window closes. The published frontier for a 256-bit curve is minutes (see the reference implementation's security notes). A ceiling at or past that frontier is a value at which the design's margin argument no longer holds. This ERC fixes no number (the frontier moves) and forbids no value; it states the consequence for whoever sets one. Implementations SHOULD state the same consequence beside their own default.

**Root overwrite is privileged.** Extension replaces the inscribed root wholesale. Whatever authority performs the overwrite can impersonate every future window. Implementations MUST gate root updates behind the same authority that authorizes spending, and SHOULD make the gate auditable. This ERC does not specify the gate; the wallet it composes with (or any inheritor) supplies it.

**Window timing on L2s and reorgs.** Windows are counted in blocks, and block production cadence varies by network. Deployment tooling SHOULD choose `validityWindow` per chain so the window holds the same wall-clock seconds everywhere. Heights during reorgs may shift membership across a window boundary; verifiers SHOULD name the height after finality where the application requires it.

**Reference-implementation testing.** The reference implementation includes property-based tests of the proof algebra: an honest-blob round-trip over randomized trees, a mutate-one-field-must-reject sweep across every blob field, window-boundary arithmetic, and ceiling-boundary checks (equality admits, +1 rejects, zero ceiling admits the current block only). The suite covers the verification methods a conformant verifier implements — blob validation, `windowOf`, and the root-construction reference — not the supporting library in the abstract; the library carries its own tests. The suite ships with the reference implementation.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
