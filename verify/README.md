# VaultMark independent verifier

Property of Kingship Holdings Inc. | KingLabs AI

`vaultmark-verify.mjs` checks a VaultMark Mark without trusting VaultMark. It is one readable file that uses nothing but Node.js itself: no packages to install, no account, and no VaultMark server involved. It reads the public VaultMark Public Ledger on GitHub (this repository), or a copy of a ledger file you give it.

## What you need

1. **Node.js** 18 or later (`node --version`).
2. **The file** you want to check, exactly as it was vaulted.
3. **Its Mark, as `mark.json`.** Every Proof Report prints it in the section "Mark for the verifier", and the web app lets you download it from an entry's version history ("Mark for the verifier (JSON)").
4. **VaultMark's public key** (`key.pem`). Its ID is printed in the Mark and in every Proof Report. Public keys are published in this repository under `keys/<public_key_id>.pem`, and each Proof Report prints the key too.

## Run it

```
node vaultmark-verify.mjs --file contract.pdf --mark mark.json --public-key key.pem
```

Or, to check against a ledger file you downloaded yourself (for example `roots/2026/2026-11-24.json` from the `ledger` branch):

```
node vaultmark-verify.mjs --file contract.pdf --mark mark.json --public-key key.pem --ledger-file 2026-11-24.json
```

It prints one line per check and a summary:

```
PASS  Fingerprint: SHA-256 3f1c…
PASS  Signature: valid Ed25519 signature, public key ID 9a0b…
PASS  Ledger root: leaf 12 of 40 in the published root 77de… for 2026-11-24 (https://raw.githubusercontent.com/kinglabs-ai/vaultmark-ledger/ledger/roots/2026/2026-11-24.json)
PASS  all three checks
```

It exits with 0 when all three pass, 1 when any fails, and 2 when it was started wrongly.

## What each check proves

| Check | What it does | What a PASS means |
|---|---|---|
| **Fingerprint** | Computes the SHA-256 of your file and compares it with the fingerprint in the Mark. | This is the exact file the Mark was issued for. Changing even one byte gives a different fingerprint. |
| **Signature** | Checks the Mark's Ed25519 signature over its exact statement (canonical JSON: keys sorted, no spaces), and that the public key's ID (SHA-256 of its SPKI DER) is the one the Mark names. | VaultMark's signing key signed this statement, with this fingerprint and this server timestamp. Changing any field breaks it. |
| **Ledger root** | Rebuilds the Mark's hash, walks its Merkle audit path (RFC 6962) up to a root, and compares that root with the one published for the Mark's UTC day in this repository's `ledger` branch. | The Mark was part of that day's published record. GitHub timestamps the commit, and the `ledger` branch cannot be rewritten, so the Mark cannot have been added or back-dated later. |

A root for a day is published after 00:10 UTC the next day. Until then, the ledger check fails with "no root is published for that day yet". Run it again later.

## The `mark.json` format

```json
{
  "format": "vaultmark-mark-proof",
  "v": 1,
  "mark": { "v": 1, "namespaceId": "…", "projectId": "KHI-0001", "itemId": "…", "version": 1, "sha256": "<64 hex>", "prevCertHash": "<64 hex or null>", "issuedAt": "2026-11-24T15:02:11.123456Z" },
  "signature": "<base64url Ed25519 signature over the canonical mark>",
  "publicKeyId": "<64 hex>",
  "markHash": "<64 hex>",
  "chainPosition": 12,
  "ledger": { "date": "2026-11-24", "leafIndex": 11, "treeSize": 40, "auditPath": ["<64 hex>", "…"], "merkleRoot": "<64 hex>", "commitSha": "<40 hex or null>" }
}
```

`mark` is the signed statement, byte for byte as VaultMark signs it (its field names come from stamp-core v0.1.0, which calls a Mark a certificate). The verifier recomputes `markHash`, the root and the key ID itself; the copies in the file are only there for people to read.

## Tests

```
node --test "verify/*.test.mjs"
```

The tests build a day of Marks the way VaultMark does and check that the verifier passes a real Mark and fails a changed file, a changed Mark, a different key, and a wrong, missing or mismatched ledger root.
