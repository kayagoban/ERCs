---
eip: TBD
title: Rotation-Mandated Wallet
description: A contract wallet whose signing key is retired when another key is named, proven against a committed list of keys the wallet will ever use.
author: Chuck Thomas (@kayagoban) <kayagoban@railjumper.com>
discussions-to: TBD
status: Draft
type: Standards Track
category: ERC
created: 2026-12-18
---

## Abstract

This ERC specifies a smart-contract wallet whose signing key is a key from
a committed list — the wallet's *rotation list* — and whose owner retires a
key by naming the next key in the list and proving its position against a
Merkle root the wallet was deployed with. A spend is an ordinary call made
by the current signer; the rotation is a separate, deliberate call. A
signature from a key that has been left behind does not authorize
anything.

## Motivation

ECDSA keys used today remain verifiable indefinitely. Signatures are public, so a key whose private half is recovered at any later time opens every account that ever signed with it. Post-quantum signature schemes (see [ERC-8499](./erc-8499.md)) exist, and are far from free: an EVM-optimized hash-based verification such as SPHINCS- (nicocsgy, ethresear.ch, June 2026) costs on the order of 127,000 gas per signature, against 3,000 gas for the `ecrecover` precompile.

This ERC specifies a wallet whose keys are retired by an action the owner takes — the rotation — so that a key recovered after it has been used no longer authorizes anything. It is intended for wallets holding classical ECDSA keys over dapp infrastructure that verifies ECDSA.

The specification assumes no backend, no update path, and no administrator key. Authorization is performed against chain state.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

A compliant wallet MUST implement the following interface:

```solidity
// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

/// @title Rotation-Mandated Wallet
interface IRotatingWallet {
    /// @notice Emitted when a rotation seats the next signer. No arguments:
    ///         listeners treat a log of this event as "the signing key
    ///         changed" and read the new state with signer().
    event SignerIsChanged();

    /// @notice The signer authorized to use the wallet right now.
    function signer() external view returns (address);

    /// @notice Position in the committed list that the current signer holds.
    ///         The first signer is position 0; each lock advances it by one.
    function hdPathIndex() external view returns (uint32);

    /// @notice The Merkle root committing to every key the wallet will ever
    ///         use, in order. Immutable after deployment.
    function transactionRoot() external view returns (bytes32);

    /// @notice The block height read at deployment. With hdPathIndex it names
    ///         the signer's derivation lane, m/44'/60'/235711'/blockOrigin'/<index>,
    ///         so two wallets from one seed cannot share a key. Immutable.
    function blockOrigin() external view returns (uint32);

    /// @notice Ether delivered to each next signer.
    function stipend() external view returns (uint256);

    /// @notice A spend. Only the current signer may call it. The call
    ///         (to, value, data) is carried out at once; if it reverts the
    ///         whole transaction reverts and the signer is unchanged.
    function transact(address to, uint256 value, bytes calldata data)
        external payable;

    /// @notice The rotation. Only the current signer may call it. `nextSigner`
    ///         MUST be the key at position hdPathIndex + 1 of the committed
    ///         list, proven by `proof` against transactionRoot. The wallet
    ///         seats nextSigner, advances hdPathIndex, pays the stipend to
    ///         nextSigner, and emits SignerIsChanged(). Once seated, the
    ///         previous signer can no longer spend.
    function lock(address nextSigner, bytes32[] calldata proof) external payable;

    /// @notice Transfer the wallet's entire ETH balance to `to`. Only the
    ///         current signer may call it.
    function scrape(address to) external;

    /// @notice Set the successor stipend.
    function setStipend(uint256 newStipend) external;

    /// @notice Accept plain ether: the wallet is a fundable address (a payer
    ///         may send to it directly, mid-transact or any time).
    receive() external payable;
}
```

### The committed list

The wallet is deployed with a Merkle root (`transactionRoot`) committing to
every key it will ever use, in order. The list is fixed at deployment and
cannot grow; a wallet that needs more keys is replaced.

- **Leaf.** The leaf for `nextSigner` at position `index` is
  `keccak256(abi.encodePacked(keccak256(abi.encode(nextSigner)), index))` —
  the key's double hash with its position appended. The position is in the
  leaf, so a proof cannot be replayed at another index.
- **Proof.** The siblings along the path from the leaf to the root, in the
  Merkle dialect of the tree's builder. `lock` MUST verify the proof
  against `transactionRoot` for `nextSigner` at `hdPathIndex + 1` and MUST
  revert if it does not verify.
- **Index.** `hdPathIndex` starts at 0 and advances by exactly one per
  `lock`. A wallet MUST NOT accept a key at any other position.

### Implementations

A plugin or front-end integrates with the wallet through six facts: the
signer getter, the index, the event, the spend door, the rotation door, and
the stipend.

- **Read state.** `signer()` MUST return the key authorized right now;
  `hdPathIndex()` MUST return the current signer's position in the list;
  `transactionRoot()` and `blockOrigin()` are immutable deployment values.
- **Watch the rotation.** `lock` MUST emit `SignerIsChanged()` on every
  rotation, with no arguments. Its signature is identical in every
  implementation, so a plugin's filter is written once: a log of
  `SignerIsChanged()` means "the key changed; call `signer()` for the new
  one".
- **Send.** `transact` MUST revert if `msg.sender != signer()`. It carries
  out the call `(to, value, data)` and MUST revert if the call fails; a
  reverted spend leaves the signer unchanged. A spend is NOT a rotation.
- **Rotate.** `lock` MUST revert if `msg.sender != signer()`. It MUST
  verify that `nextSigner` sits at `hdPathIndex + 1` in the committed list
  (by the leaf and proof above) and MUST revert with `BadProof` if it does
  not. On success it MUST set `signer` to `nextSigner`, set `hdPathIndex`
  to the new position, deliver the stipend to `nextSigner`, and emit
  `SignerIsChanged()`.
- **Derive the next key.** The next signer is derived from the list's
  lane: the signer lane's family segment is `blockOrigin`, and position
  `n` is the key at `m/44'/60'/235711'/<blockOrigin>'/<n>` (the reference
  implementation's convention). The wallet MUST NOT verify the derivation;
  authentication is by `msg.sender` and the list proof alone.
- **Exit.** `scrape` MUST revert if `msg.sender != signer()` and MUST
  transfer the wallet's entire ETH balance to `to`.
- **Stipend.** `stipend()` is the ether handed to each next signer;
  `setStipend` changes it (the caller MUST be the current signer). See
  below.

### Stipend guidelines

The stipend exists to keep the next signer funded: without delivery the
successor would have to find ether of its own before it could spend or
rotate again.

- `lock` MUST deliver the stipend to `nextSigner` before the rotation
  completes.
- MAY deliver less than the full stipend if the wallet's balance is
  insufficient (delivering the whole balance, when it is less than the
  stipend, is the required minimum).
- SHOULD keep the remaining balance in the wallet. The stipend is working
  fuel for the current signer, not a distribution.
- The stipend SHOULD be sized to the expected cost of one future action
  (a spend or a rotation): estimate the gas such an action consumes,
  multiply by a conservative gas-price margin, and set `stipend` to that
  product via `setStipend` when network conditions change. Estimating
  future gas prices on-chain is not attempted: a contract cannot know what
  gas will cost when the wallet is next used.

## Rationale

- **Possession as authentication.** The wallet authenticates by
  `msg.sender` alone. A transaction from the signer key is the signature;
  the rotation is a deliberate action by the same key.
- **Rotation as a separate call.** A spend is an ordinary call and carries
  no rotation: the owner decides when a key has been used enough to retire,
  and the wallet stays put while it is in use. This keeps the spend as
  cheap as the call it makes, and leaves the rotation as the one deliberate
  act that changes the wallet's constitution.
- **The list is committed at deployment.** The wallet can only ever hand
  to keys its deployment committed to, so a key that can be named is a
  key the holder planned; a recovered key cannot name an arbitrary
  successor and keep the wallet.
- **The stipend.** Delivering ether on every rotation keeps the wallet
  from reaching an unfunded state.
- **Derivation is unverified.** The wallet does not and cannot check that
  `nextSigner` belongs to any particular derivation path. The specification
  fixes the rotation and its proof; key custody conventions are the
  holder's affair.

## Backwards Compatibility

This is the first standard for rotation-mandated wallets; there is no prior
standard whose behavior it breaks. Its interface is deliberately plain —
`signer()`, `hdPathIndex()`, `transact(to, value, data)`, `lock(nextSigner,
proof)`, `scrape(to)`, `setStipend(newStipend)`, `SignerIsChanged()` — so
tooling that already reads a wallet's signer and makes calls has little new
to learn: a wallet is a fundable contract account whose signer can be
swapped by a proof-gated call.

## Reference Implementation

A reference implementation accompanies this ERC in the companion repository ([github.com/kayagoban/succession-contracts](https://github.com/kayagoban/succession-contracts)), which can be cloned and built with [Foundry](https://getfoundry.sh): `forge test` runs the full test suite covering the normative clauses of this specification (the committed-list proof, the position binding of the leaf, the rotation and its stipend, the spend path and its revert, the scrape and the stipend setter). The core of the reference implementation is `SerialWallet.sol`, deployable alone as a wallet.

The same repository provides `SuccessionWallet.sol`, which composes this ERC with [the companion block-clock ERC](./erc-XXX-blockclock-signature-schedule.md) (the block-clock signature schedule) at one address. The composed implementation demonstrates that message-signing authority and spending authority are independent compartments; neither specification requires the other.

## Security Considerations

**Mortality, not hardness.** This scheme does not resist key recovery; it retires a recovered key by moving the wallet to a successor on the list. The threat it exists for is not only the quantum computer. A mathematical advance that recovers secp256k1 keys is a recovery means of the same kind, and the rotation answers it the same way. Long-lived secret keys are replaced by a queue of keys whose successor is fixed at deployment. Recovery of the phrase or root material backing the whole key queue remains fatal, as with any HD wallet.

**Rotation is the deliberate act.** A spend does not rotate, by design: the current signer stays in charge until it calls `lock`. An attacker who recovers a spent key finds the wallet still in the key's hands if the owner has not rotated; rotation is the owner's move and cannot be done by the attacker (it requires the signer key and the proof). Wallet software SHOULD prompt for a rotation when the key has been used.

**The list bound.** A conformant wallet can only hand to a key of its committed list, at the next position and no other. A proof for a wrong position, or for a key not in the list, MUST revert.

**The receipt-status difference from a call-only wallet.** A `transact` that fails reverts the whole transaction, so `receipt.status` is 0; a `lock` that succeeds emits `SignerIsChanged()`. The `TransactionIsSuccess(bool)` event of earlier drafts is not part of this design: a spend's outcome is the transaction's own status.

**ERC-20 and other tokens.** `scrape` moves ETH only; token drainage, if offered, is an implementation extension.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
