import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import test from 'node:test'

// The workbench only reads the language preference at module load.
Object.defineProperty(globalThis, 'localStorage', { value: { getItem: () => null } })
const { locales, toYAML } = await import('./ui/common.js')
const { parseCurl } = await import('./ui/request.js')
const { sourceTarget } = await import('./ui/source.js')
const { summarize } = await import('./ui/overview.js')
const { matchesRequest, rankRequests } = await import('./ui/logs.js')
const { analysisSummary } = await import('./ui/analyze.js')
const { podSample } = await import('./ui/resources.js')

test('Pod sample matches the namespace and name and counts only HTTP responses for the error rate', () => {
  const workload = 'lab/runner'
  assert.deepEqual(podSample([
    { workload, code: 200 }, { workload, code: 503 }, { workload, outcome: 'blocked' },
    { workload: 'lab/runner-2', code: 503 }, { workload: 'test/runner', outcome: 'blocked' }
  ], workload), { total: 3, blocked: 1, errors: 1, responses: 2 })
})

test('diagnostic codes have a title and remediation in every locale', () => {
  const dir = new URL('.', import.meta.url)
  const files = readdirSync(dir).filter(f => /^analyze.*\.go$/.test(f) && !f.endsWith('_test.go'))
  const codes = new Set()
  for (const file of files) {
    const src = readFileSync(new URL(file, dir), 'utf8')
    for (const [, code] of src.matchAll(/\b(?:problem|warning)\("([\w]+)"\)/g)) codes.add(code)
  }
  for (const { messages } of Object.values(locales)) {
    for (const code of codes) {
      assert.ok(messages['finding_' + code], code)
      assert.ok(messages['hint_' + code], code)
    }
  }
})

test('system checks retain full counts, partial coverage and error priority across samples', () => {
  const warning = { severity: 'warning', name: 'pending' }
  const error = { severity: 'error', name: 'invalid' }
  const summary = analysisSummary([
    { kind: 'Pod', count: 2, warnings: 1, errors: 0, findings: [warning] },
    { kind: 'TrafficPolicy', count: 500, warnings: 0, errors: 47, findings: [error], unavailable: 'timeout' },
    { kind: 'SecurityProfile', count: 0, warnings: 0, errors: 0 }
  ])
  assert.deepEqual(summary, {
    count: 502, errors: 47, warnings: 1, incomplete: 1,
    findings: [{ ...error, kind: 'TrafficPolicy' }, { ...warning, kind: 'Pod' }]
  })
})

test('sample distribution separates EPE blocks from HTTP status and groups exact names', () => {
  const rows = [{ host: 'api', code: 403 }, { host: 'api-alt', code: 503 }, { host: 'api', outcome: 'blocked' }]
  assert.deepEqual(rankRequests(rows, 'host'), [
    { name: 'api', total: 2, client: 1, server: 0, blocked: 1 },
    { name: 'api-alt', total: 1, client: 0, server: 1, blocked: 0 }
  ])
  assert.equal(matchesRequest(rows[1], { group: { field: 'host', name: 'api' } }), false)
})

test('gateway interval distinguishes no series from zero traffic and counts HTTP classes', () => {
  assert.deepEqual(summarize({ codes: null }), {})
  assert.equal(summarize({ codes: {}, seconds: 15 }).rate, 0)
  assert.equal(summarize({ codes: { 200: 30 }, seconds: 10, rate: 2.5 }).rate, 2.5)
  assert.deepEqual(summarize({ codes: { 0: 1, 200: 9, 404: 2, 423: 3, 503: 1 }, seconds: 8 }),
    { total: 16, client: 5, server: 1, rate: 2 })
})

test('log filters combine the selected interval, response, workload and EPE evidence', () => {
  const point = { at: '2026-12-12T12:00:15Z', seconds: 15 }
  const row = { at: point.at, code: 423, workload: 'ns/report', actions: ['block:block:ns/p/r#1'], outcome: 'blocked' }
  const filter = { point, query: 'NS/REPORT', status: '4xx', result: 'blocked' }
  assert.equal(matchesRequest(row, filter), true)
  assert.equal(matchesRequest({ ...row, at: '2026-12-12T12:00:00Z' }, filter), false)
  assert.equal(matchesRequest({ ...row, outcome: undefined }, filter), false)
  assert.equal(matchesRequest(row, { ...filter, query: 'ns/p/r', status: '423' }), true)
  assert.equal(matchesRequest(row, { ...filter, status: '403' }), false)
})

test('import only the supported HTTP fields from cURL', () => {
  const url = 'https://api.example.test/reports?a=1&b=2'
  const command = "curl '" + url + "' \\\n  -X POST --header \"X-Test: report: 42\""
  assert.deepEqual(parseCurl(command), { method: 'POST', url, headers: [{ name: 'X-Test', value: 'report: 42' }] })
  assert.deepEqual(parseCurl('curl --url ' + url), { method: 'GET', url, headers: [] })
  for (const input of ["curl '" + url, 'curl file:///tmp/input', 'curl ' + url + ' -d data', 'curl ' + url + ' -H'])
    assert.equal(parseCurl(input), undefined)
})

test('copying Kubernetes labels keeps YAML 1.1 boolean-like strings quoted', () => {
  assert.match(toYAML({ matchLabels: { enabled: 'on' } }), /enabled: "on"/)
})

const native = 'agents.kruise.io/security-profile'
const legacy = 'agents.kruise.io/security-rules'
const network = 'agents.kruise.io/e2b-network'
const rule = { name: 'tcpRules', match: [{ methods: ['GET'] }] }
const tcp = [{ name: 'deny-ssh', match: [{ ports: [22] }] }]
const sandbox = { kind: 'Sandbox', body: { rules: [rule], tcpPolicy: { rules: tcp } } }

test('a TCP checkpoint and an HTTP rule named tcpRules have distinct sources', () => {
  const live = { [native]: JSON.stringify({ rules: [rule], tcpRules: tcp }) }
  const step = { rule: rule.name }
  assert.deepEqual(sourceTarget(sandbox, step, live).comparable, [rule, rule])
  const checkpoint = sourceTarget(sandbox, { ...step, tcp: true }, live)
  assert.deepEqual(checkpoint.published, tcp)
  assert.equal(checkpoint.path, native + '.tcpRules')
  assert.equal(checkpoint.comparable, undefined)
})

test('resolve a mixed Sandbox to its native or generated rule source', () => {
  const generated = { name: 'agentio-e2b-allow-web', match: [{ domains: ['api.example.test'] }] }
  const policy = { kind: 'Sandbox', body: { rules: [rule, generated] } }
  const live = { [legacy]: JSON.stringify([rule]), [network]: '{"network":{"allowOut":["api.example.test"]}}' }
  assert.equal(sourceTarget(policy, { rule: rule.name }, live).path, legacy + '[0]')
  assert.equal(sourceTarget(policy, { rule: generated.name }, live).path, network)
  const combined = { [native]: JSON.stringify({ tcpRules: tcp }), [network]: live[network] }
  const checkpoint = sourceTarget(sandbox, { rule: 'tcpRules', tcp: true }, combined)
  assert.equal(checkpoint.hint, 'tcpHint')
  assert.deepEqual(checkpoint.current.tcpRules, tcp)
  assert.deepEqual(checkpoint.current[network], JSON.parse(live[network]))
  live[legacy] = JSON.stringify([generated])
  assert.equal(sourceTarget(policy, { rule: generated.name }, live).path, legacy + '[0]')
})

test('a malformed live annotation leaves the last published rule readable', () => {
  for (const value of ['{', '{"rules":{}}', '{"rules":[{"name":"tcpRules","match":{}}]}']) {
    const result = sourceTarget(sandbox, { rule: rule.name }, { [native]: value })
    assert.equal(result.hint, 'invalidAnnotation')
    assert.equal(result.current, value)
    assert.equal(result.published, rule)
  }
})

test('English and Chinese expose the same messages', () => {
  assert.deepEqual(Object.keys(locales.en.messages).sort(), Object.keys(locales['zh-CN'].messages).sort())
})
