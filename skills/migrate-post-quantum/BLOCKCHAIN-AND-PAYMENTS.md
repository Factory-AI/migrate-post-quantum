# Blockchain and agent payments

#### When to use this file

Units with code that signs for a blockchain account, runs a program or contract that checks signatures, or pays or charges for an API through a payment protocol such as x402. It covers wallets and account keys, transaction building, sponsors and facilitators, on-chain verification, and the payment messages that carry signatures over HTTP.

Signed tokens and key publication are in [IDENTITY-AND-SIGNING.md](IDENTITY-AND-SIGNING.md). A hosted wallet, custodian, RPC provider or facilitator is also a vendor question: see [VENDORS.md](VENDORS.md).

Tags such as [S1] point to the source table at the end. Networks change these rules by upgrade, so open the source during the audit and record what it says that day. If lookups are not possible, do not state a network's current support as a fact: name the source as the check to run, as a blocker or in a `needs_validation` record.

## Core discipline (include in every agent prompt for this domain)

```
- For every signature, identify four things: who signs, who verifies, where the key
  comes from, and which network or payment scheme fixes the algorithm.
- The network decides which account signatures are valid. A post-quantum library in
  the repository does not mean that the network accepts its signatures.
- A payment adds a second gate. The network may accept an algorithm that the payment
  scheme, the facilitator or the wallet does not. Check each one separately.
- One payment can carry several signatures: the payer, the fee sponsor, a signed
  offer or receipt, a sign-in message. Record each key and role separately.
- These are signature uses. Harvest-now-decrypt-later does not apply. What matters is
  what a forged signature could do, and for how long the key controls something.
- Never open a wallet file, keystore, seed phrase or environment file. Record the
  path or variable name and who holds the key.
- Never sign, simulate, send, verify or settle a transaction or payment. Reading a
  chain or a facilitator over the network is live observation: do it only when your
  brief enables it.
- A proposal is not support. Record its status, and whether the network in use has
  activated it.
```

## What to look for

**Account and wallet keys**
Code that creates, imports or derives a key pair for an account, and the places that hold it: a file, an environment variable, a KMS or HSM, a browser wallet, a custodian. Record the algorithm, the network, what the account controls (a balance, a program upgrade, token minting, a fee reserve) and whether the account can change its key without changing its address. On Solana, a wallet's address is its Ed25519 public key [S1], so a new key normally means a new address and moving what the old one holds. NEAR accounts can hold several keys of different schemes at once [S2].

**Transaction building and signing**
Calls that sign a transaction or a typed message, and the code that serializes it. The scanner has no patterns for these, so search for names such as `signTransaction`, `signTypedData`, `signMessage`, `Keypair.fromSecretKey`, `privateKeyToAccount` and `SignedDelegateAction`. Record which transaction version the code builds, and every place that assumes a fixed signature or key length.

**What the network accepts**
Name the network and check its own documentation. Points to start from:

- **Solana.** Each transaction signer provides one 64-byte Ed25519 signature [S3]. The precompiled verification programs cover Ed25519, secp256k1 and secp256r1, all of them classical [S4]. SIMD-0759 proposes signers that use ML-DSA-44; its status was "Idea" when read, so it is not something to build on yet [S5]. A program-derived address has no private key, and only its program can sign for it [S1]. Such a program can apply its own signature check, but the account that pays the transaction fee still signs with Ed25519 [S5]. Record the two separately.
- **NEAR.** NEP-645, status Final, defines ML-DSA-65 as a scheme for access keys and transaction signatures. Validator keys stay Ed25519 [S6]. Contracts have a separate host function, `ml_dsa_verify`, for ML-DSA-65 signatures [S7].
- **Sui.** The documentation describes ML-DSA-65 for account signatures and as a multisig member, and says from which protocol version each network accepts it [S8]. Verification inside a Move contract is a different feature with its own availability: the module's source limits it to devnet and testnet [S9].
- **Aptos.** AIP-137, status Accepted, specifies SLH-DSA-SHA2-128s for accounts behind a feature flag [S10]. Acceptance of the proposal does not show that the flag is on. Check the network's enabled features, or write a `needs_validation` record.

For any other network, including Ethereum and other EVM networks, find the equivalent page. If you cannot find one, say so; do not infer support from a library or an announcement.

**On-chain verification**
Programs and contracts that check a signature themselves: `ecrecover`, `isValidSignature`, calls to a verification program or host function, multisig and smart account code, bridges and oracles. The contract is the verifier, so record whether it can be upgraded, who holds that authority, and whether the algorithm is fixed in the code. On EVM networks, ERC-1271 lets a contract account define its own check through `isValidSignature(hash, signature)` [S11]. A caller that only recovers an address from an ECDSA signature does not use that path.

**x402 payments**
In x402 v2 over HTTP, the client sends a signed payment in the `PAYMENT-SIGNATURE` header [S12]. The resource server can verify and settle it itself or delegate both to a facilitator [S13]. The signature format comes from the payment scheme and the network, so read the scheme document for each pair in use:

- **EVM, `exact` with EIP-3009** (the default method). The payer signs a transfer authorization. The scheme describes a 65-byte signature that must recover to the payer's address, and the token contract is called to settle it [S14].
- **Solana, `exact`.** The payer signs a transaction, and the sponsor adds its own signature as fee payer before submitting it [S15]. Those are two keys with two owners.
- **NEAR, `exact`.** The payer signs a `SignedDelegateAction`. The scheme tells facilitators to accept `ed25519` or `secp256k1` [S16], although the network also has ML-DSA-65 keys [S6]. This is the second gate in practice: the account could move before the payment path can.

Record the client, the facilitator and the `payTo` account as different owners. If a third party runs the facilitator, its algorithm support is `control: vendor`. Use the same value when the network fixes the algorithm, and name the network.

**Signatures around the payment**
These do not always depend on the network, so they may be able to move first:

- Signed offers and receipts can be EIP-712 or JWS. The JWS form names its algorithm in `alg` and its key in `kid` [S17]. RFC 9964 registers `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` as JOSE algorithms [S18]. Whether the parties that check the receipts accept them is a blocker to settle first. Receipts can be kept as evidence for a dispute [S17], so record how long they must stay verifiable.
- Wallet sign-in messages use `eip191` or `ed25519` as their type [S19].
- HTTP message signatures can identify the paying agent, with the accepted algorithms listed in `signatureSchemes` [S20].

**Size limits**
Post-quantum signatures are larger, and payment code meets several limits at once. Sizes in bytes [S21] [S22]:

| Algorithm | Public key | Signature |
|---|---|---|
| ML-DSA-44 | 1,312 | 2,420 |
| ML-DSA-65 | 1,952 | 3,309 |
| ML-DSA-87 | 2,592 | 4,627 |
| SLH-DSA-SHA2-128s | 32 | 7,856 |

- **Transaction size.** Solana limits legacy and v0 transactions to 1,232 bytes and v1 transactions to 4,096 [S3]. Every signature in the table is larger than the first limit, and the last two are larger than the second. An ML-DSA-44 key and signature together take 3,732 bytes, which leaves little of a v1 transaction for anything else. An x402 facilitator accepts only version 0 unless it advertises more in `extra.transactionVersions` [S15].
- **HTTP headers.** HTTP sets no limit of its own, but servers do [S23]. By default nginx rejects a request header field larger than 8K [S24], and Node.js allows 16 KiB for all headers together [S25]. x402 puts Base64-encoded JSON in the header [S12], and some schemes put an already encoded transaction inside it [S15] [S16], so the size grows by a third twice. Record the limit at every proxy, gateway and server on the path.
- **Storage.** Look for fixed-length columns, account layouts and message fields for keys and signatures. Some networks store a hash in place of the key: NEAR returns `ml-dsa-65-hash:` entries when it lists an account's keys [S2], which breaks code that expects to read the key back. A size limit is a blocker on the signature's record, not a record of its own.

**Signature bytes used as an identifier**
Code that removes duplicates, prevents replay or looks up a payment by its signature. ML-DSA signing is randomized by default, so one key can produce many valid signatures for the same message, and Sui's module warns against using the bytes as an identifier or replay key [S9]. List these places as evidence and steps on the record of that signature, not as separate records, even when the signing key belongs to someone else.

## Universal moves (apply across the above)

- In the unit result's `notes`, write one line for each payment or transaction path: network, scheme and version, signer, verifier, key holder, fee payer, algorithm, and the smallest size limit on the path.
- Answer four questions in order: does the network accept a post-quantum account key, does the payment scheme allow it, does the facilitator or custodian support it, does the wallet or SDK in use produce it. The first "no" is the blocker to record.
- List the keys with the widest authority first: program upgrade, token minting, treasury, fee reserve, multisig members. These usually outlive any single payment key.
- Choose the approach by what stops the change. The network does not accept it: `wait_for_ecosystem`, naming the proposal and where its status is published. A facilitator or custodian does not: `vendor_request`. Your own contract fixes the algorithm: name the new contract version and the move of its funds as steps, and any missing network support as the blocker. The network accepts several keys for an account: `add_pq_alongside_classical`.
- Adding a post-quantum key does not finish the work. While a classical key can still act for the account, a forged classical signature can too. Sui's documentation gives this warning for address aliases [S8]. Put the removal of the classical key in the steps, after recovery has been tested.
- Keep key changes human. Creating an account key, rotating it, moving funds and changing an upgrade authority are tasks for a person, never for a remediation agent.

## Validation rules (apply before recording ANY finding here)

- The record names the network, and for a payment also the scheme and its version.
- The record says who signs, who verifies, where the key comes from and who can change the algorithm.
- A statement that a network accepts an algorithm cites that network's own documentation or specification, with the date read. It says whether it is about account signatures or verification inside a contract.
- A proposal is called a proposal, with its status.
- A proposed target fits the transaction and header limits on its path, or the limit is listed as a blocker.
- The severity follows [ALGORITHMS.md](ALGORITHMS.md#severity-bands) and what the key controls. The word "blockchain" does not raise it.
- No seed phrase, private key or wallet file content appears anywhere in the result, and no transaction or payment was made.

## Sources

All sources were read on 2026-12-31. Where a source is a specification in a repository, the default branch was read.

| Tag | Source |
|---|---|
| S1 | Solana documentation, wallets: https://github.com/solana-foundation/solana-com/blob/main/apps/docs/content/docs/en/core/wallets.mdx |
| S2 | NEAR documentation, access keys: https://docs.near.org/protocol/accounts-contracts/access-keys |
| S3 | Solana documentation, transactions: https://github.com/solana-foundation/solana-com/blob/main/apps/docs/content/docs/en/core/transactions/index.mdx |
| S4 | Solana documentation, precompiled programs: https://github.com/solana-foundation/solana-com/blob/main/apps/docs/content/docs/en/core/programs/precompiles.mdx |
| S5 | SIMD-0759, Typed Transaction Signers: https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0759-typed-transaction-signers.md |
| S6 | NEP-645: https://github.com/near/NEPs/blob/master/neps/nep-0645.md |
| S7 | nearcore design note on post-quantum signatures: https://github.com/near/nearcore/blob/master/docs/architecture/how/post_quantum_signatures.md |
| S8 | Sui documentation, post-quantum signatures: https://docs.sui.io/develop/transactions/transaction-auth/post-quantum-signatures |
| S9 | Sui framework, `sui::mldsa`: https://github.com/MystenLabs/sui/blob/main/crates/sui-framework/packages/sui-framework/sources/crypto/mldsa.move |
| S10 | AIP-137: https://github.com/aptos-foundation/AIPs/blob/main/aips/aip-137-post-quantum-aptos-accounts-via-slh-dsa-sha2-128s.md |
| S11 | ERC-1271: https://github.com/ethereum/ERCs/blob/master/ERCS/erc-1271.md |
| S12 | x402 v2, HTTP transport: https://github.com/x402-foundation/x402/blob/main/specs/transports-v2/http.md |
| S13 | x402 v2 specification, facilitator interface: https://github.com/x402-foundation/x402/blob/main/specs/x402-specification-v2.md |
| S14 | x402 `exact` scheme on EVM: https://github.com/x402-foundation/x402/blob/main/specs/schemes/exact/scheme_exact_evm.md |
| S15 | x402 `exact` scheme on Solana: https://github.com/x402-foundation/x402/blob/main/specs/schemes/exact/scheme_exact_svm.md |
| S16 | x402 `exact` scheme on NEAR: https://github.com/x402-foundation/x402/blob/main/specs/schemes/exact/scheme_exact_near.md |
| S17 | x402 offer and receipt extension: https://github.com/x402-foundation/x402/blob/main/specs/extensions/extension-offer-and-receipt.md |
| S18 | RFC 9964: https://www.rfc-editor.org/rfc/rfc9964.html |
| S19 | x402 sign-in extension: https://github.com/x402-foundation/x402/blob/main/specs/extensions/sign-in-with-x.md |
| S20 | x402 HTTP message signatures extension: https://github.com/x402-foundation/x402/blob/main/specs/extensions/http-message-signatures.md |
| S21 | FIPS 204, Table 2: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf |
| S22 | FIPS 205, Table 2: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf |
| S23 | RFC 9110, section 5.4: https://www.rfc-editor.org/rfc/rfc9110.html#section-5.4 |
| S24 | nginx, `large_client_header_buffers`: https://nginx.org/en/docs/http/ngx_http_core_module.html#large_client_header_buffers |
| S25 | Node.js, `http.maxHeaderSize`: https://nodejs.org/docs/latest-v22.x/api/http.html#httpmaxheadersize |
