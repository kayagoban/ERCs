---
eip: TBD
title: Rotation-Mandated Wallet
description: A contract wallet whose signing key expires after each transaction and is replaced by a fresh key with each spend.
author: Chuck Thomas (@kayagoban) <kayagoban@railjumper.com>
discussions-to: TBD
status: Draft
type: Standards Track
category: ERC
created: 2026-12-18
---

## Abstract

This ERC specifies a smart-contract wallet that limits the lifetime of its ECDSA signing key. The wallet's signing key is valid for exactly one transaction; using the wallet rotates the key. The replacement key is supplied with the transaction, and is provisioned with ether so it can fund its own first transaction. A signature from a previously used key does not authorize anything.

## Motivation

ECDSA keys used today remain verifiable indefinitely. Signatures are public, so a key whose private half is recovered at any later time opens every account that ever signed with it. Post-quantum signature schemes (see [ERC-8499](./erc-8499.md)) exist, and are far from free: an EVM-optimized hash-based verification such as SPHINCS- (nicocsgy, ethresear.ch, June 2026) costs on the order of 127,000 gas per signature, against 3,000 gas for the `ecrecover` precompile.

This ERC specifies keys that expire by construction, so rotation does not depend on user action. It is intended for wallets holding classical ECDSA keys over dapp infrastructure that verifies ECDSA.

The specification assumes no backend, no update path, and no administrator key. Authorization is performed against chain state.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

A compliant wallet MUST implement the following interface:

```solidity
// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

/// @title Rotation-Mandated Wallet
interface IRotatingWallet {
    /// @notice Emitted on every rotation, before the external cargo call
    ///         executes. Takes no arguments: listeners treat a log of this
    ///         event as "the signing key changed" and read the new state
    ///         with signer().
    event SignerIsChanged();

    /// @notice Announced after the cargo's external call, with its
    ///         verdict: true if the spend delivered, false if the call
    ///         failed. The rotation STILL STANDS either way (see
    ///         transact); this event is the on-chain record of the
    ///         cargo's fate. A conformant wallet's own software MUST
    ///         convey the same fact to the originating caller; this
    ///         event is the chain's copy of the truth for monitors and
    ///         indexers. Every transact that reaches the cargo call emits
    ///         exactly one TransactionIsSuccess.
    event TransactionIsSuccess(bool success);

    /// @notice The signer authorized to use the wallet right now.
    function signer() external view returns (address);

    /// @notice The seat's block height: the block at which the current
    ///         signer became the signer (the deploy block at birth; the
    ///         rotation block after a transact). Not a count of rotations.
    function hdPathIndex() external view returns (uint64);

    /// @notice Ether delivered to each next signer.
    function stipend() external view returns (uint256);

    /// @notice The spending entry point. The rotation is the mission;
    ///         the spend is its cargo. Ordering is fixed:
    ///         (1) checks (caller authority, non-self succession);
    ///         (2) signer = nextSigner, emit SignerIsChanged(),
    ///             hdPathIndex = block.number — UNCONDITIONALLY;
    ///         (3) stipend delivered to nextSigner (whole balance if
    ///             less than the stipend);
    ///         (4) the cargo call (to, value, data) executes under a
    ///             capped gas budget (see the epilogue-reserve clause);
    ///         (5) emit TransactionIsSuccess(cargo call's success).
    ///         NOTHING after step (2) can revert the demotion: a
    ///         reentrant call from the callee meets the new signer, a
    ///         hostile callee cannot starve the announcement, and a
    ///         failed cargo leaves the value in the wallet — held by
    ///         the successor, who may retry it. Every attempt consumes
    ///         one rotation: a key is used whether or not the spend
    ///         lands. The successor's seat is the rotation block's
    ///         height — the block clock names it, so no rotation of this
    ///         wallet (or of any wallet from the same seed) re-seats a
    ///         key.
    function transact(address to, uint256 value, bytes calldata data,
                      address nextSigner) external payable;

    /// @notice Transfer the wallet's entire ETH balance to `to`.
    function scrape(address to) external;

    /// @notice Set the successor stipend.
    function setStipend(uint256 newStipend) external;

    /// @notice Accept plain ether: the wallet is a fundable address (a payer
    ///         may send to it directly, mid-transact or any time).
    receive() external payable;
}
```

### Implementations

A plugin or front-end integrates with the wallet through six facts: the signer getter, the index, the event, the spend door, the exit, and the stipend. Nothing else needs to be read.

- **Read state.** `signer()` MUST return the key authorized right now; `hdPathIndex()` MUST return the seat's block height — the block at which the current signer became the signer: the deploy block at birth (as named by the deployer), the rotation block after a `transact`. It is not a count of rotations. Both are contract state, and both change only on a rotation.
- **Watch the rotation.** `transact` MUST emit `SignerIsChanged()` on every key change, with no arguments. Its signature is identical in every implementation, so a plugin's filter is written once: a log of `SignerIsChanged()` means "the key changed; call `signer()` for the new one".
- **Send.** `transact` MUST revert if `msg.sender != signer()`, and MUST revert if `nextSigner == signer()` (self-succession). It MUST set `signer` to `nextSigner` and set `hdPathIndex` to `block.number` before the external call executes, so a reentrant call from the callee sees the new signer, not the old one. The demotion MUST be unconditional: once the checks pass, no later step of `transact` — stipend delivery, the cargo call, the outcome announcement — may abort, revert, or unwind the rotation. A failed cargo MUST emit `TransactionIsSuccess(false)` and MUST leave the cargo's `value` in the wallet; a successful cargo MUST emit `TransactionIsSuccess(true)`.
- **Derive the next key.** `nextSigner` MUST be freshly derived by the holder's device: the signer lane's seat is the block height, so the key at the seat `n = hdPathIndex` is the current signer (e.g. HD path `m/44'/60'/235711'/0/<n>`), and a successor's seat becomes the rotation block's height. The contract MUST NOT verify the derivation; authentication is by `msg.sender` alone.
- **Exit.** `scrape` MUST transfer the wallet's entire ETH balance to `to`.
- **Stipend.** `stipend()` is the ether handed to each next signer; `setStipend` changes it. See below.

### Stipend guidelines

The stipend exists to prevent the rotation from reaching an unfunded state: without delivery the wallet would deadlock after one rotation. Implementations:

- MUST deliver the stipend to `nextSigner` BEFORE the cargo call executes. The successor is funded no matter what the callee does; the wallet never reaches an unfunded state through a spend.
- MAY deliver less than the full stipend if the wallet's balance is insufficient (delivering the whole balance, when it is less than the stipend, is the required minimum).
- SHOULD keep the remaining balance in the wallet. The stipend is working fuel for the current signer, not a distribution: draining the treasury into each successor key would fragment funds across an ever-growing set of keys.
- A conformant wallet's own software MAY observe `TransactionIsSuccess(false)` events whose proximate cause is wallet balance (cargo `value` plus stipend exceeding the balance at rotation) and MAY suggest to the holder that `setStipend` be increased. The standard requires no diagnostic. Cargo starvation is deliberate design: the money to complete a failed spend is now held by the spend's new owner.

### The epilogue gas reserve

Because nothing after the demotion may revert the demotion, the announcement (one `TransactionIsSuccess(bool)` event) must be affordable no matter what the callee does. A bare external call forwards all remaining gas, and the 63/64 rule (EIP-150) would leave only 1/64 of the original budget for the aftermath — starvation-dependent, not a rule. Therefore:

- `transact` MUST pass the cargo an explicit gas budget: the frame's remaining gas minus a reserve, and the reserve MUST be no less than one and a half times the gas cost of the epilogue's mandated operations under the chain's current schedule. (The mandated epilogue is one `LOG2` event — `TransactionIsSuccess(bool)`: 375 base + 375 for one topic + 8×32 data bytes = 1,006 gas at the time of writing; 1.5× yields 1,509, rounded to 1,510 in the reference implementation. The multiplier is headroom against a future schedule change repricing log operations; the pair "one LOG2, half-again headroom" is the standard's rule, not any year's number.)
- The reserve is DENIED TO THE CALLEE, never burned by the wallet: EIP-150's cap on forwarded gas can only enlarge the effective reserve beyond the constant, never shrink it below. Even a callee that burns every forwarded unit cannot starve the announcement, on any chain.
- `transact` MUST degrade to a zero cargo budget rather than revert if the frame arrives with less gas than the reserve (guarded subtraction; a starved outer call must fail forward, not panic).

**Sizing.** The stipend SHOULD be sized to the expected cost of one future `transact` execution, not to the full successor balance. A practical method: estimate the gas consumed by a typical `transact` (the base rotation overhead plus the largest anticipated inner spend), multiply by a conservative gas-price margin, and set `stipend` to that product via `setStipend` when network conditions change. The reference implementation ships a fixed, holder-chosen stipend. Estimating future gas prices on-chain is not attempted: a contract cannot know what gas will cost when the wallet is next used.

## Rationale

- **Possession as authentication.** The wallet authenticates by `msg.sender` alone. A transaction from the signer key is both the signature and the rotation, so key expiry does not depend on a policy the user must remember.
- **The stipend.** Delivering ether on every rotation prevents the wallet from reaching an unfunded state.
- **Derivation is unverified.** The wallet does not and cannot check that `nextSigner` belongs to any particular derivation path. The specification fixes only the rotation semantics; key custody conventions are the holder's affair. Publishing a conventional path (as in the SHOULD above) makes wallets mutually recognizable by tooling.

## Backwards Compatibility

This is the first standard for rotation-mandated wallets; there is no prior standard whose behavior it breaks.

Its breakage surface is the *application layer's habits*, and it is bounded. Before this ERC, a dapp could treat `receipt.status` as proof its payment landed — for every wallet, always. Under rotation-first semantics a green receipt records that the ROTATION succeeded; the cargo's fate is announced by `TransactionIsSuccess(bool)` (emitted once per transact, true on delivery, false on failure). A dapp that never learns of this ERC experiences only silence where a success toast once fired — never a false success — and its chain-state reads (balances, orders) self-correct on the next sync. The migration burden on dapps is deliberately zero: conformant wallet SOFTWARE (the extension or front-end that mediates `transact`) owns the duty of reporting cargo failure to the originating caller in the caller's existing channels. A legacy dapp behind a conformant translator sees the world through unchanged eyes. A dapp integrating DIRECTLY with the contract (no mediator) SHOULD read the `TransactionIsSuccess(bool)` event from the receipt it already fetches.

**Explorers and the lost revert reason.** Before this ERC, a failed inner call reverted the transaction: `receipt.status` was `0` and block explorers showed the revert — out of gas, a revert string, `invalid` — beside the transaction. Under rotation-first semantics the transaction SUCCEEDS (`status` 1) and the inner call's failure is flattened to `ok = false`: the receipt carries the one-bit verdict and nothing about the cause. The cause is still on chain in the execution trace (`debug_traceTransaction` reports `out of gas`, `execution reverted` with the revert data, `invalid opcode` on the inner call frame), and the committed calldata names the cargo target and payload. Block explorers and indexers that decode this wallet class SHOULD surface the inner-call failure the way they surface a reverted transaction: when the receipt's `TransactionIsSuccess(bool)` is `false`, parse the trace frame for the cargo call and show its error and revert data. Without that, the reason a spend failed — the case that historically reached the user through the explorer — is unavailable from the receipt alone.

## Reference Implementation

A reference implementation accompanies this ERC in the companion repository ([github.com/kayagoban/succession-contracts](https://github.com/kayagoban/succession-contracts)), which can be cloned and built with [Foundry](https://getfoundry.sh): `forge test` runs the full test suite covering the normative clauses of this specification (rotation-first semantics, unconditional demotion under a failing cargo, stipend-before-cargo delivery, the epilogue gas reserve under gas-burning and clamped-budget callees, calldata integrity through the capped call, and the independent-baseline differential equivalence). The core of the reference implementation is `SerialWallet.sol`, deployable alone as a wallet.

The same repository provides `SuccessionWallet.sol`, which composes this ERC with [the companion block-clock ERC](./erc-XXX-blockclock-signature-schedule.md) (the block-clock signature schedule) at one address. The composed implementation demonstrates that message-signing authority and spending authority are independent compartments; neither specification requires the other.

## Security Considerations

**Mortality, not hardness.** This scheme does not resist key recovery; it expires the recovered key's usefulness. The threat it exists for is not only the quantum computer. A mathematical advance that recovers secp256k1 keys is a recovery means of the same kind, and the rotation answers it the same way. Long-lived secret keys are replaced by a queue of short-lived ones. An adversary who recovers a spent key finds the wallet has moved to its successor. Recovery of the phrase or root material backing the whole key queue remains fatal, as with any HD wallet.

**Succession correctness.** Demotion of the previous key MUST precede the external call, and MUST survive every outcome of it: the demotion is the transaction's purpose, the spend is its cargo. A wallet that pays first and rotates later can be re-entered by the still-authorized key during the call; a wallet whose demotion can be unwound by a failing cargo grants the callee authority over the wallet's constitution.

**The receipt-status asymmetry.** Because a failed cargo does not revert the transaction, `receipt.status` no longer implies the spend delivered. A dapp that reports success from the status bit alone will under-report (show nothing where a success toast was earned) — it will not mis-report. The cargo's verdict is read from `TransactionIsSuccess(bool)`: every `transact` that reaches the cargo call emits exactly one such event, so `true` is positive proof of delivery and `false` is proof it did not deliver. Wallet software that mediates the wallet MUST convey cargo failure to the originating caller; the `TransactionIsSuccess` event is the chain's copy of the truth for monitors and indexers. Integration guides SHOULD state: for this wallet class, the `TransactionIsSuccess` event is the  verdict of execution.

**ERC-20 and other tokens.** `scrape` moves ETH only; token drainage, if offered, is an implementation extension.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
