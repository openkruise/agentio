import { api, btn, details, h, input, labelFor, note, notices, query, select, t } from './common.js'
import { clock, intervalLabel, readCost } from './overview.js'

const pageSize = 7
const outcome = row => row.outcome && labelFor('epe', row.outcome)
const source = row => row.gateway ? (row.epe ? 'linked' : 'gatewayOnly') : 'epeOnly'

export function matchesRequest(row, { query, status, result, point, group }) {
  if (group && row[group.field] !== group.name) return false
  if (status && !(status.endsWith('xx') ? Math.floor(row.code / 100) === Number(status[0]) : String(row.code) === status)) return false
  if (result && row.outcome !== result) return false
  if (point) {
    const age = Date.parse(point.at) - Date.parse(row.at)
    if (age < 0 || age >= point.seconds * 1000) return false
  }
  return !query || [row.id, row.workload, row.host, row.path, row.method, row.gateway, row.epe, row.actions, row.skipped]
    .join(' ').toLowerCase().includes(query.trim().toLowerCase())
}

export function rankRequests(rows, field) {
  const counts = new Map()
  for (const row of rows) {
    const name = row[field]
    if (!name) continue
    const count = counts.get(name) || { name, total: 0, client: 0, server: 0, blocked: 0 }
    count.total++
    if (row.code >= 400 && row.code < 500) count.client++
    if (row.code >= 500 && row.code < 600) count.server++
    if (row.outcome === 'blocked') count.blocked++
    counts.set(name, count)
  }
  return [...counts.values()].sort((a, b) => b.total - a.total).slice(0, 5)
}

export function logScope(data) {
  return t(data.backend === 'sls' ? 'slsScope' : 'logScope', { n: data.tail, minutes: data.window / 60 })
}

function summary(data) {
  const ok = data.replicas.filter(r => !r.error).length
  const fields = data.replicas.map(r => h('li', {},
    h('code', {}, r.name),
    r.error ? h('span', { class: 'obs-fail' }, r.error) : h('span', {},
      t('parsedLogs', { n: r.count, skipped: r.skipped || 0 }), r.truncated && ' · ' + t('truncated'))))
  if (!fields.length) return note(t('noLogPods'))
  return details(h('span', { class: ok < data.replicas.length ? 'obs-fail' : '' },
    data.backend === 'sls' ? 'Logstore · ' + data.replicas[0].name : t('readCoverage', { ok, total: data.replicas.length }),
    data.truncated && ' · ' + t('truncated')),
    h('ul', { class: 'obs-sources' }, fields), ok < data.replicas.length)
}

function requestDetail(row, diagnose) {
  const item = (key, value) => value != null && value !== '' && [h('dt', {}, key), h('dd', {}, value)]
  const canFill = row.method && row.host && row.path && ['http', 'https'].includes(row.scheme) && /^[^/]+\/[^/]+$/.test(row.workload)
  return h('article', { class: 'card obs-detail', id: 'request-detail', tabindex: '-1' },
    h('div', { class: 'card-head' }, h('h2', {}, t('logDetail')),
      h('span', { class: row.gateway && row.epe ? 'obs-ok' : 'subtle' }, t(source(row)))),
    h('div', { class: 'card-body' },
      h('code', { class: 'obs-path' }, row.method, ' ', row.path || row.host || '—'),
      h('dl', {},
        item('Request ID', row.id), item(t('sourcePod'), row.workload), item(t('destinationHost'), row.host),
        item(t('responseCode'), row.code), item(t('durationMs'), row.duration), item(t('responseFlags'), row.flags),
        item('Gateway', row.gateway), item('EPE', row.epe)),
      row.epe && h('div', { class: 'obs-events' },
        h('strong', { class: ['blocked', 'error'].includes(row.outcome) ? 'obs-fail' : 'obs-ok' }, 'EPE · ', outcome(row)),
        row.actions?.map(action => h('code', {}, action)),
        row.skipped?.map(action => h('code', {}, t('state_skipped'), ' · ', action))),
      note(t('hiddenFields'))),
    canFill && h('div', { class: 'card-foot' },
      btn(t('diagnoseLog') + ' →', () => diagnose(row), { class: 'primary' }), note(t('diagnoseHint'))))
}

function listEntry(row, selected, choose) {
  const color = row.code >= 500 ? 'obs-server' : row.code >= 400 ? 'obs-client' : ''
  return h('li', {}, btn([
    h('time', {}, clock(row.at)), h('code', { class: color }, row.code ?? 'EPE'),
    h('span', { class: 'obs-request' },
      h('span', {}, h('b', {}, row.method), ' ', row.path || row.host || '—'),
      h('small', {}, [row.workload, row.host, outcome(row)].filter(Boolean).join(' · '))),
    h('small', {}, row.duration != null ? row.duration + ' ms' : '—')
  ], choose, { class: 'obs-entry', 'aria-pressed': String(selected) }))
}

export function requestLogs(session, render, diagnose) {
  let data, busy, error, criteria, offset, index, results
  let field = 'workload', replica = '', candidates = []
  function open(status, point, workload, sample) {
    replica = ''
    candidates = sample?.candidates || []
    data = sample
    error = undefined
    filter(status, point, workload)
  }
  function filter(status = '', point, workload) {
    criteria = { query: '', status, result: '', point, group: workload && { field: 'workload', name: workload } }
    offset = index = 0
  }
  filter()
  async function load() {
    if (busy) return
    busy = true
    error = undefined
    render()
    try {
      data = (await api('logs' + (replica ? query({ replica }) : ''))).data
      candidates = data.candidates || []
      offset = index = 0
    } catch (e) {
      error = e
    } finally {
      busy = false
      render()
    }
  }
  function selectReplica(value) {
    replica = value
    data = undefined
    filter()
    void load()
  }
  function update(key, value) {
    criteria[key] = value
    offset = index = 0
    display()
  }
  function controls() {
    const statuses = new Set(['2xx', '3xx', '4xx', '5xx', ...data.records.filter(r => r.code != null).map(r => String(r.code))])
    if (criteria.status) statuses.add(criteria.status)
    const outcomes = [...new Set(data.records.map(r => r.outcome).filter(Boolean))].sort()
    return h('div', { class: 'obs-filters' },
      input(criteria.query, v => update('query', v), { type: 'search', placeholder: t('searchLogs'), 'aria-label': t('searchLogs') }),
      criteria.point && btn(intervalLabel(criteria.point) + ' ×', () => { criteria.point = null; render() }, { title: t('clearTime') }),
      criteria.group && btn(criteria.group.name + ' ×', () => {
        criteria.group = null
        offset = index = 0
        render()
      }, { class: 'compact' }),
      select([['', t('allCodes')], ...Array.from(statuses, v => [v, v])], criteria.status, v => update('status', v), { 'aria-label': t('responseCode') }),
      select([['', t('allOutcomes')], ...outcomes.map(v => [v, labelFor('epe', v)])], criteria.result, v => update('result', v), { 'aria-label': t('epeResult') }),
      btn(t('resetLogs'), () => { filter(); render() }))
  }
  function ranking(rows) {
    const groups = rankRequests(rows, field)
    const labels = { workload: t('sourcePod'), host: t('destinationHost') }
    const pick = name => {
      criteria.group = { field, name }
      offset = index = 0
      render()
      document.querySelector('.obs-filters input').focus()
    }
    return h('section', { class: 'card obs-ranking' },
      h('div', { class: 'card-head' }, h('h2', {}, t('sampleGroups')),
        h('div', { class: 'segments' }, Object.entries(labels).map(([key, label]) =>
          btn(label, () => { field = key; display() }, { 'aria-pressed': String(field === key) })))),
      h('div', { class: 'card-body' },
        h('div', { class: 'obs-rank-row subtle' }, [labels[field], t('logCount'), '4xx', '5xx', t('epeBlocks')].map(v => h('span', {}, v))),
        groups.map(g => btn([g.name, g.total, g.client, g.server, g.blocked].map(v => h('span', {}, v)),
          () => pick(g.name), { class: 'obs-rank-row' })),
        !groups.length && note(t('noGroupField'))))
  }
  function display() {
    const rows = data.records.filter(row => matchesRequest(row, criteria))
    const flip = delta => {
      offset += delta
      index = 0
      display()
      results.querySelector('.obs-entry')?.focus()
    }
    const choose = i => {
      index = i
      display()
      const compact = matchMedia('(max-width: 800px)').matches
      results.querySelector(compact ? '#request-detail' : '.obs-entry[aria-pressed=true]').focus({ preventScroll: !compact })
    }
    results.replaceChildren(h('section', { class: 'card' },
      h('div', { class: 'card-head' }, h('h2', {}, t('sampleRows', { n: rows.length })), note(t('newestFirst'))),
      h('ul', { class: 'rows' }, rows.slice(offset, offset + pageSize).map((r, i) => listEntry(r, index === i, () => choose(i)))),
      !rows.length && h('p', { class: 'empty' }, t(data.records.length ? 'noMatchesLogs' : 'noLogs')),
      rows.length > pageSize && h('div', { class: 'card-foot' },
        h('span', { class: 'count' }, (offset + 1) + ' – ' + Math.min(offset + pageSize, rows.length) + ' / ' + rows.length),
        btn(t('previous'), () => flip(-pageSize), { class: 'compact', disabled: !offset }),
        btn(t('next'), () => flip(pageSize), { class: 'compact', disabled: offset + pageSize >= rows.length }))),
      ...(rows.length ? [requestDetail(rows[offset + index], diagnose)] : []),
      ...(rows.length && !criteria.group ? [ranking(rows)] : []))
  }
  function page() {
    results = h('div', { class: 'obs-columns obs-results' })
    if (data) display()
    return h('div', { class: 'obs-page' },
      h('div', { class: 'obs-title' },
        h('div', {}, h('h1', {}, t('logs')), note(session.logBackend === 'sls' ? 'SLS' : 'Pod Logs  ·  ' + session.systemNamespace)),
        h('div', { class: 'actions obs-log-actions' },
          candidates.length > 0 && select([['', t('autoPods')], ...candidates.map(v => [v, v])], replica, selectReplica,
            { class: 'obs-select-pod', disabled: busy, 'aria-label': t('selectLogPod') }),
          data && note(t('updatedAt', { time: clock(data.at) })),
          btn(t(busy ? 'listing' : 'refresh'), load, { disabled: busy }))),
      notices(error),
      data && h('section', { class: 'card' },
        h('div', { class: 'card-body obs-meta' },
          h('div', { class: 'stack' }, h('strong', {}, logScope(data)),
            data.sampled && h('span', { class: 'obs-client' }, t('sampledLogs', { n: data.replicas.length, total: candidates.length })),
            h('span', {}, readCost(data), ' · ', t('logCache'))),
          summary(data))),
      data && controls(), results)
  }
  return { page, load, filter: open, loaded: () => !!data }
}
