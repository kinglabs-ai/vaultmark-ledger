#!/usr/bin/env node
// VaultMark independent verifier. Property of Kingship Holdings Inc. | KingLabs AI
//
// Checks a VaultMark Mark without trusting VaultMark's servers. It uses only
// Node.js itself (node:crypto, node:fs, node:url, and fetch for the public ledger): no
// packages to install, nothing to trust but this one readable file.
//
//   node vaultmark-verify.mjs --file <the file> --mark <mark.json> --public-key <key.pem> [--ledger-file <day.json>]
//
// It prints PASS or FAIL for each of three checks, and exits 0 only if all pass:
//
//   1. Fingerprint  The file's SHA-256 is the one the Mark records.
//   2. Signature    The Mark's Ed25519 signature is valid for its exact
//                   statement under the given public key, and that key's ID
//                   (SHA-256 of its SPKI DER) is the one the Mark names.
//   3. Ledger root  The Mark is one of the leaves of its UTC day's Merkle root
//                   (RFC 6962), and that root is the one published for that
//                   day in the VaultMark Public Ledger (this repository,
//                   branch `ledger`, file roots/YYYY/YYYY-MM-DD.json). With
//                   --ledger-file, the day's file is read from disk instead of
//                   downloaded (for example a copy you fetched yourself).
//
// mark.json is a "VaultMark Mark proof": the signed statement, the signature,
// and the Merkle audit path for its day. Every value in it is recomputed or
// checked here; none is taken on trust.

import { createHash, createPublicKey, verify } from 'node:crypto'
import { readFileSync, realpathSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

export const LEDGER_RAW_BASE = 'https://raw.githubusercontent.com/kinglabs-ai/vaultmark-ledger/ledger'
const HEX64 = /^[0-9a-f]{64}$/
const STATEMENT_KEYS = ['issuedAt', 'itemId', 'namespaceId', 'prevCertHash', 'projectId', 'sha256', 'v', 'version']

// ── The same rules VaultMark signs with (stamp-core v0.1.0) ──────────────────

/** Canonical JSON: keys sorted, no whitespace, recursively. Only strings, safe integers, booleans, null, arrays and plain objects. */
export function canonicalize(value) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value)
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new TypeError('canonical JSON allows safe integers only')
    return JSON.stringify(value)
  }
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`
  if (typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype) {
    return `{${Object.keys(value)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`)
      .join(',')}}`
  }
  throw new TypeError('canonical JSON: unsupported value')
}

const sha256 = (...parts) => {
  const h = createHash('sha256')
  for (const p of parts) h.update(p)
  return h.digest()
}

/** The Mark's hash: SHA-256 of the canonical {certificate, signature}. The next Mark chains to it, and the day's root is built from these. */
export const markHash = (statement, signature) => sha256(Buffer.from(canonicalize({ certificate: statement, signature }), 'utf8')).toString('hex')

/** RFC 6962 / RFC 9162: the root a leaf's audit path leads to, or null if the path cannot fit a tree of that size. */
export function rootFromAuditPath(leafHex, leafIndex, treeSize, path) {
  if (!Number.isSafeInteger(leafIndex) || !Number.isSafeInteger(treeSize) || leafIndex < 0 || leafIndex >= treeSize) return null
  let fn = leafIndex
  let sn = treeSize - 1
  let r = sha256(Buffer.from([0x00]), Buffer.from(leafHex, 'hex'))
  for (const p of path) {
    if (!HEX64.test(p) || sn === 0) return null
    const sibling = Buffer.from(p, 'hex')
    if (fn % 2 === 1 || fn === sn) {
      r = sha256(Buffer.from([0x01]), sibling, r)
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) {
          fn = Math.floor(fn / 2)
          sn = Math.floor(sn / 2)
        }
      }
    } else {
      r = sha256(Buffer.from([0x01]), r, sibling)
    }
    fn = Math.floor(fn / 2)
    sn = Math.floor(sn / 2)
  }
  return sn === 0 ? r.toString('hex') : null
}

// ── The three checks ──────────────────────────────────────────────────────────

function statementProblem(s) {
  if (!s || typeof s !== 'object' || Array.isArray(s)) return 'the Mark has no statement'
  const keys = Object.keys(s).sort()
  if (keys.join(',') !== STATEMENT_KEYS.join(',')) return 'the statement does not have exactly the fields a Mark signs'
  if (s.v !== 1) return 'unknown statement version'
  if (!HEX64.test(s.sha256)) return 'the statement has no SHA-256 fingerprint'
  if (typeof s.issuedAt !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(s.issuedAt)) return 'the statement has no server timestamp'
  return null
}

/** 1. The file's SHA-256 against the Mark's. */
export function checkFingerprint(fileBytes, proof) {
  const problem = statementProblem(proof?.mark)
  if (problem) return { ok: false, detail: problem }
  const actual = sha256(fileBytes).toString('hex')
  return actual === proof.mark.sha256
    ? { ok: true, detail: `SHA-256 ${actual}` }
    : { ok: false, detail: `the file's SHA-256 is ${actual}, the Mark records ${proof.mark.sha256}` }
}

/** 2. Ed25519 over the canonical statement, with the key the Mark names. */
export function checkSignature(proof, publicKeyPem) {
  const problem = statementProblem(proof?.mark)
  if (problem) return { ok: false, detail: problem }
  let key
  try {
    key = createPublicKey(publicKeyPem)
  } catch {
    return { ok: false, detail: 'the public key could not be read (expected a PEM public key)' }
  }
  if (key.asymmetricKeyType !== 'ed25519') return { ok: false, detail: 'the public key is not an Ed25519 key' }
  const keyId = sha256(key.export({ type: 'spki', format: 'der' })).toString('hex')
  if (proof.publicKeyId !== keyId) return { ok: false, detail: `this public key's ID is ${keyId}; the Mark was signed with ${proof.publicKeyId}` }
  if (typeof proof.signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(proof.signature)) return { ok: false, detail: 'the signature is not a base64url Ed25519 signature' }
  const valid = verify(null, Buffer.from(canonicalize(proof.mark), 'utf8'), key, Buffer.from(proof.signature, 'base64url'))
  return valid ? { ok: true, detail: `valid Ed25519 signature, public key ID ${keyId}` } : { ok: false, detail: 'the signature does not match this statement and key' }
}

/** Reads the published day: a local file, or the public ledger on GitHub. */
export async function loadLedgerDay(date, { ledgerFile, fetchImpl = globalThis.fetch } = {}) {
  if (ledgerFile) return { text: readFileSync(ledgerFile, 'utf8'), source: ledgerFile }
  const url = `${LEDGER_RAW_BASE}/roots/${date.slice(0, 4)}/${date}.json`
  const res = await fetchImpl(url)
  if (res.status === 404) return { text: null, source: url }
  if (!res.ok) throw new Error(`the ledger answered ${res.status}`)
  return { text: await res.text(), source: url }
}

/** 3. The Mark is a leaf of its day's root, and that root is the published one. */
export async function checkLedgerRoot(proof, options = {}) {
  const problem = statementProblem(proof?.mark)
  if (problem) return { ok: false, detail: problem }
  const l = proof.ledger
  if (!l || typeof l !== 'object') return { ok: false, detail: 'the Mark carries no ledger proof' }
  const day = proof.mark.issuedAt.slice(0, 10)
  if (l.date !== day) return { ok: false, detail: `the proof is for ${l.date}, but the Mark was issued on ${day} (UTC)` }
  if (!Array.isArray(l.auditPath)) return { ok: false, detail: 'the proof has no audit path' }
  const leaf = markHash(proof.mark, proof.signature)
  const root = rootFromAuditPath(leaf, l.leafIndex, l.treeSize, l.auditPath)
  if (!root) return { ok: false, detail: 'the audit path does not fit a tree of that size' }
  let published
  try {
    published = await loadLedgerDay(day, options)
  } catch (err) {
    return { ok: false, detail: `the VaultMark Public Ledger could not be read: ${err instanceof Error ? err.message : 'unknown error'}` }
  }
  if (published.text === null) return { ok: false, detail: `no root is published for ${day} yet (${published.source}); roots are published after 00:10 UTC the next day` }
  let file
  try {
    file = JSON.parse(published.text)
  } catch {
    return { ok: false, detail: `the ledger file is not JSON (${published.source})` }
  }
  if (file?.v !== 1 || file.date !== day || !HEX64.test(file.merkleRoot) || !Number.isSafeInteger(file.certCount)) return { ok: false, detail: `the ledger file is not a VaultMark Public Ledger day (${published.source})` }
  if (file.certCount !== l.treeSize) return { ok: false, detail: `the published day has ${file.certCount} Marks; the proof is for a tree of ${l.treeSize}` }
  if (file.merkleRoot !== root) return { ok: false, detail: `the Mark leads to root ${root}; the ledger publishes ${file.merkleRoot} for ${day}` }
  return { ok: true, detail: `leaf ${l.leafIndex + 1} of ${l.treeSize} in the published root ${root} for ${day} (${published.source})` }
}

/** Runs all three checks. */
export async function verifyAll({ fileBytes, proof, publicKeyPem, ledgerFile, fetchImpl }) {
  return [
    { name: 'Fingerprint', ...checkFingerprint(fileBytes, proof) },
    { name: 'Signature', ...checkSignature(proof, publicKeyPem) },
    { name: 'Ledger root', ...(await checkLedgerRoot(proof, { ledgerFile, fetchImpl })) },
  ]
}

// ── Command line ─────────────────────────────────────────────────────────────

function args(argv) {
  const out = {}
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (!a.startsWith('--')) throw new Error(`unexpected argument: ${a}`)
    const name = a.slice(2)
    if (name === 'help') {
      out.help = true
      continue
    }
    const v = argv[i + 1]
    if (v === undefined || v.startsWith('--')) throw new Error(`--${name} needs a value`)
    out[name] = v
    i++
  }
  return out
}

const USAGE = 'usage: node vaultmark-verify.mjs --file <the file> --mark <mark.json> --public-key <key.pem> [--ledger-file <day.json>]'

async function main() {
  let a
  try {
    a = args(process.argv.slice(2))
  } catch (err) {
    console.error(err.message)
    console.error(USAGE)
    process.exit(2)
  }
  if (a.help || !a.file || !a.mark || !a['public-key']) {
    console.error(USAGE)
    process.exit(a.help ? 0 : 2)
  }
  let proof
  try {
    proof = JSON.parse(readFileSync(a.mark, 'utf8'))
  } catch {
    console.error('mark.json could not be read as JSON')
    process.exit(2)
  }
  const results = await verifyAll({ fileBytes: readFileSync(a.file), proof, publicKeyPem: readFileSync(a['public-key'], 'utf8'), ledgerFile: a['ledger-file'] })
  for (const r of results) console.log(`${r.ok ? 'PASS' : 'FAIL'}  ${r.name}: ${r.detail}`)
  const all = results.every((r) => r.ok)
  console.log(all ? 'PASS  all three checks' : 'FAIL  at least one check failed')
  process.exit(all ? 0 : 1)
}

// Run only when started as a program, not when imported (the tests import it).
if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) await main()
