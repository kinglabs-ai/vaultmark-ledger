// Tests for the independent verifier, with Node.js built-ins only:
//   node --test "verify/*.test.mjs"
// A day of Marks is made here the way VaultMark makes them (Ed25519 over the
// canonical statement, RFC 6962 Merkle root of the Mark hashes); the verifier
// must PASS a real Mark and FAIL a changed file, a changed Mark, a wrong key
// and a wrong or missing ledger root.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { canonicalize, checkFingerprint, checkLedgerRoot, checkSignature, markHash, rootFromAuditPath, verifyAll } from './vaultmark-verify.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const H = (...parts) => {
  const h = createHash('sha256')
  for (const p of parts) h.update(p)
  return h.digest()
}

// RFC 6962, written out separately from the verifier: MTH and PATH.
function mth(leaves) {
  if (leaves.length === 0) return H()
  if (leaves.length === 1) return H(Buffer.from([0]), leaves[0])
  let k = 1
  while (k * 2 < leaves.length) k *= 2
  return H(Buffer.from([1]), mth(leaves.slice(0, k)), mth(leaves.slice(k)))
}
function auditPath(m, leaves) {
  if (leaves.length <= 1) return []
  let k = 1
  while (k * 2 < leaves.length) k *= 2
  return m < k ? [...auditPath(m, leaves.slice(0, k)), mth(leaves.slice(k))] : [...auditPath(m - k, leaves.slice(k)), mth(leaves.slice(0, k))]
}

const { publicKey, privateKey } = generateKeyPairSync('ed25519')
const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString()
const publicKeyId = H(publicKey.export({ type: 'spki', format: 'der' })).toString('hex')
const file = Buffer.from('The original file, exactly as it was vaulted.')

function makeDay(n, ours) {
  const marks = []
  let prev = null
  for (let i = 0; i < n; i++) {
    const statement = {
      v: 1,
      namespaceId: randomUUID(),
      projectId: 'KHI-0001',
      itemId: randomUUID(),
      version: 1,
      sha256: H(i === ours ? file : Buffer.from(`other file ${i}`)).toString('hex'),
      prevCertHash: prev,
      issuedAt: `2026-11-24T${String(10 + (i % 10)).padStart(2, '0')}:00:00.000001Z`,
    }
    const signature = sign(null, Buffer.from(canonicalize(statement), 'utf8'), privateKey).toString('base64url')
    prev = markHash(statement, signature)
    marks.push({ statement, signature, hash: prev })
  }
  const leaves = marks.map((m) => Buffer.from(m.hash, 'hex'))
  const root = mth(leaves).toString('hex')
  const m = marks[ours]
  const proof = {
    format: 'vaultmark-mark-proof',
    v: 1,
    mark: m.statement,
    signature: m.signature,
    publicKeyId,
    markHash: m.hash,
    chainPosition: ours + 1,
    ledger: { date: '2026-11-24', leafIndex: ours, treeSize: n, auditPath: auditPath(ours, leaves).map((b) => b.toString('hex')), merkleRoot: root, commitSha: null },
  }
  return { proof, ledgerDay: { certCount: n, date: '2026-11-24', merkleRoot: root, v: 1 } }
}

const dir = mkdtempSync(path.join(tmpdir(), 'vm-verify-'))
const put = (name, body) => {
  const p = path.join(dir, name)
  writeFileSync(p, typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body))
  return p
}
const noFetch = () => {
  throw new Error('the test must not use the network')
}

test('canonical JSON and the Mark hash follow stamp-core exactly', () => {
  assert.equal(canonicalize({ b: 1, a: [true, null, 'x'], c: { z: 0, y: 'é' } }), '{"a":[true,null,"x"],"b":1,"c":{"y":"é","z":0}}')
  assert.throws(() => canonicalize({ a: 1.5 }))
  assert.throws(() => canonicalize({ a: undefined }))
})

test('RFC 6962: every leaf of every tree size up to 33 walks back to its root, and no other', () => {
  for (let n = 1; n <= 33; n++) {
    const leaves = Array.from({ length: n }, (_, i) => H(Buffer.from(`leaf ${i}`)))
    const root = mth(leaves).toString('hex')
    for (let m = 0; m < n; m++) {
      const p = auditPath(m, leaves).map((b) => b.toString('hex'))
      assert.equal(rootFromAuditPath(leaves[m].toString('hex'), m, n, p), root, `n=${n} m=${m}`)
      if (n > 1) assert.notEqual(rootFromAuditPath(leaves[m].toString('hex'), (m + 1) % n, n, p), root, 'the wrong position fails')
    }
  }
  assert.equal(rootFromAuditPath('00'.repeat(32), 5, 3, []), null)
})

test('PASS for a real Mark: right file, right key, published root', async () => {
  for (const [n, ours] of [[1, 0], [7, 3], [16, 15], [33, 32]]) {
    const { proof, ledgerDay } = makeDay(n, ours)
    const results = await verifyAll({ fileBytes: file, proof, publicKeyPem, ledgerFile: put(`day-${n}.json`, ledgerDay), fetchImpl: noFetch })
    assert.deepEqual(results.map((r) => [r.name, r.ok]), [['Fingerprint', true], ['Signature', true], ['Ledger root', true]], JSON.stringify(results))
  }
})

test('FAIL for a changed file: one byte is enough', () => {
  const { proof } = makeDay(5, 2)
  const changed = Buffer.from(file)
  changed[0] ^= 1
  assert.equal(checkFingerprint(changed, proof).ok, false)
  assert.equal(checkFingerprint(file, proof).ok, true)
})

test('FAIL for a changed Mark: any field of the statement, or the signature', async () => {
  const { proof, ledgerDay } = makeDay(6, 4)
  const ledgerFile = put('day-6.json', ledgerDay)
  for (const change of [
    (p) => (p.mark.issuedAt = '2026-11-24T09:00:00.000000Z'),
    (p) => (p.mark.projectId = 'KHI-0002'),
    (p) => (p.mark.version = 2),
    (p) => (p.mark.sha256 = H(Buffer.from('another file')).toString('hex')),
    (p) => (p.signature = `${p.signature.slice(0, -2)}${p.signature.endsWith('AA') ? 'AB' : 'AA'}`),
    (p) => (p.mark.extra = 'x'),
  ]) {
    const p = structuredClone(proof)
    change(p)
    const sig = checkSignature(p, publicKeyPem)
    const root = await checkLedgerRoot(p, { ledgerFile, fetchImpl: noFetch })
    assert.equal(sig.ok, false, `signature check: ${sig.detail}`)
    assert.equal(root.ok, false, `ledger check: ${root.detail}`)
  }
})

test('FAIL for a wrong ledger root, a wrong count, a different day, an unpublished day, a broken path', async () => {
  const { proof, ledgerDay } = makeDay(9, 5)
  const cases = [
    { ...ledgerDay, merkleRoot: H(Buffer.from('not it')).toString('hex') },
    { ...ledgerDay, certCount: 10 },
    { ...ledgerDay, date: '2026-11-23' },
  ]
  for (const day of cases) assert.equal((await checkLedgerRoot(proof, { ledgerFile: put(`bad-${randomUUID()}.json`, day), fetchImpl: noFetch })).ok, false)
  const p = structuredClone(proof)
  p.ledger.auditPath[0] = H(Buffer.from('swapped')).toString('hex')
  assert.equal((await checkLedgerRoot(p, { ledgerFile: put('good.json', ledgerDay), fetchImpl: noFetch })).ok, false)
  const missing = await checkLedgerRoot(proof, { fetchImpl: async () => new Response('', { status: 404 }) })
  assert.equal(missing.ok, false)
  assert.match(missing.detail, /no root is published for 2026-11-24 yet/)
})

test('FAIL for a different key, even a valid Ed25519 one', () => {
  const { proof } = makeDay(3, 1)
  const other = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }).toString()
  assert.equal(checkSignature(proof, other).ok, false)
  assert.equal(checkSignature(proof, 'not a key').ok, false)
})

test('the command line prints PASS or FAIL per check, and exits 0 only when all pass', () => {
  const { proof, ledgerDay } = makeDay(4, 1)
  const run = (fileBytes, p, day) =>
    spawnSync(process.execPath, [path.join(here, 'vaultmark-verify.mjs'), '--file', put(`f-${randomUUID()}`, fileBytes), '--mark', put(`m-${randomUUID()}.json`, p), '--public-key', put('key.pem', publicKeyPem), '--ledger-file', put(`d-${randomUUID()}.json`, day)], { encoding: 'utf8' })
  const ok = run(file, proof, ledgerDay)
  assert.equal(ok.status, 0, ok.stdout + ok.stderr)
  assert.match(ok.stdout, /^PASS {2}Fingerprint: /m)
  assert.match(ok.stdout, /^PASS {2}Signature: /m)
  assert.match(ok.stdout, /^PASS {2}Ledger root: /m)
  const bad = run(Buffer.from('a different file'), proof, ledgerDay)
  assert.equal(bad.status, 1)
  assert.match(bad.stdout, /^FAIL {2}Fingerprint: /m)
  assert.match(bad.stdout, /^PASS {2}Signature: /m)
  assert.match(bad.stdout, /^FAIL {2}at least one check failed/m)
  assert.equal(spawnSync(process.execPath, [path.join(here, 'vaultmark-verify.mjs')], { encoding: 'utf8' }).status, 2, 'missing arguments: usage, exit 2')
})

test('it needs nothing but Node.js: no package imports', async () => {
  const { readFileSync } = await import('node:fs')
  const src = readFileSync(path.join(here, 'vaultmark-verify.mjs'), 'utf8')
  const imports = [...src.matchAll(/^import .* from '([^']+)'/gm)].map((m) => m[1])
  assert.ok(imports.length > 0)
  for (const i of imports) assert.match(i, /^node:/, `${i} is a Node.js built-in`)
})
