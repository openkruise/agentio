import { api, btn, h, locale, note, notices, t } from './common.js'

export const clock = (at) => new Date(at).toLocaleTimeString(locale, { hour12: false })
export const intervalLabel = p => clock(Date.parse(p.at) - p.seconds * 1000) + ' – ' + clock(p.at)
const number = n => n == null ? '—' : n.toLocaleString(locale, { maximumFractionDigits: 2 })
export const readCost = data => t('readCost', { ms: data.tookMs, kb: number(data.bytes / 1024) })
const components = { agentiod: 'agentiod', gateway: 'Gateway', epe: 'EPE', cni: 'CNI', ztunnel: 'ztunnel', admin: 'Admin' }

export function summarize(p) {
  const totals = { total: 0, client: 0, server: 0 }
  if (!p.codes) return {}
  for (const [code, value] of Object.entries(p.codes)) {
    totals.total += value
    if (/^4\d\d$/.test(code)) totals.client += value
    if (/^5\d\d$/.test(code)) totals.server += value
  }
  totals.rate = p.rate ?? totals.total / p.seconds
  return totals
}

function indicators(point) {
  const { rate, total, client, server } = summarize(point)
  const item = (key, value, unit, caption, color = '') => h('div', {},
    h('span', {}, key), h('div', { class: 'obs-number ' + color }, number(value), h('small', {}, unit)), note(caption))
  const share = n => total ? t('responseShare', { n: number(100 * n / total) }) : '—'
  return h('section', { class: 'card obs-stats' },
    item(t('requestRate'), rate, 'req/s', t('requestCount', { n: number(total) })),
    item(t('latencyP99'), point.p99, 'ms', t('gatewayLatency')),
    item(t('responses', { group: '4xx' }), client, '', share(client), 'obs-client'),
    item(t('responses', { group: '5xx' }), server, '', share(server), 'obs-server'))
}

function svg(name, attrs, ...children) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', name)
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value)
  node.append(...children)
  return node
}

function trend(history, current, choose) {
  const points = history.map(summarize)
  const max = Math.max(4, ...points.flatMap(p => [p.client || 0, p.server || 0]))
  const top = Math.ceil(max / 4) * 4
  const start = Date.parse(history[0].at)
  const span = Date.parse(history.at(-1).at) - start
  const x = i => span ? 54 + 575 * (Date.parse(history[i].at) - start) / span : 340
  const y = n => 164 - 146 * n / top
  const chart = svg('svg', { viewBox: '0 0 660 200', role: 'img', 'aria-label': t('errorTrend') })
  for (let i = 0; i <= 4; i++) {
    const level = i * top / 4
    chart.append(svg('line', { x1: 42, x2: 645, y1: y(level), y2: y(level), stroke: 'var(--line)' }),
      svg('text', { x: 36, y: y(level) + 4, 'text-anchor': 'end' }, number(level)),
      svg('text', { x: 54 + 556 * i / 4, y: 188, 'text-anchor': 'middle' }, clock(start + span * i / 4)))
  }
  const width = Math.min(20, ...history.slice(1).map((_, i) => (x(i + 1) - x(i)) * 0.65))
  chart.append(svg('line', { x1: x(current), x2: x(current), y1: 12, y2: 164, stroke: 'var(--tint)', 'stroke-width': 15 }))
  let path = ''
  points.forEach((p, i) => {
    if (p.client == null) return
    path += (points[i - 1]?.client == null ? 'M' : 'L') + x(i) + ' ' + y(p.client)
    chart.append(svg('rect', { x: x(i) - width / 2, y: y(p.server), width, height: 164 - y(p.server), fill: 'var(--teal)' }))
  })
  chart.append(svg('path', { d: path, fill: 'none', stroke: 'var(--rust)', 'stroke-width': 2.5 }))
  points.forEach((p, i) => {
    if (p.client == null) return
    const left = i === 0 ? 42 : Math.max(x(i) - 28, (x(i - 1) + x(i)) / 2)
    const right = i === points.length - 1 ? 645 : Math.min(x(i) + 28, (x(i) + x(i + 1)) / 2)
    chart.append(svg('circle', { cx: x(i), cy: y(p.client), r: current === i ? 4.5 : 2.4, fill: 'var(--rust)' }),
      svg('rect', { x: left, y: 4, width: right - left, height: 166, fill: 'transparent', class: 'obs-hit' },
        svg('title', {}, intervalLabel(history[i]) + ' · 4xx ' + p.client + ' · 5xx ' + p.server)))
    chart.lastChild.addEventListener('click', () => choose(i))
  })
  return chart
}

function breakdown(point, openLogs) {
  const rows = Object.entries(point.codes || {}).filter(([, n]) => n > 0).sort((a, b) => b[1] - a[1])
  const total = summarize(point).total
  return h('section', { class: 'card obs-breakdown' },
    h('div', { class: 'card-head' }, h('h2', {}, t('responseCodes')), h('span', { class: 'count' }, 'HTTP')),
    h('div', { class: 'card-body' },
      !rows.length && note(t(point.codes ? 'noRequests' : 'noInterval')),
      rows.map(([code, n]) => {
        const color = code[0] === '4' ? 'obs-client' : code[0] === '5' ? 'obs-server' : ''
        const content = [h('code', {}, code), h('meter', { min: 0, max: total, value: n }), h('span', {}, number(n))]
        return openLogs && code !== 'other'
          ? btn(content, () => openLogs(code, point), { class: 'obs-code ' + color, id: 'code-' + code,
            title: t('codeLogs', { code }), 'aria-label': t('codeLogs', { code }) + ' · ' + number(n) })
          : h('div', { class: 'obs-code ' + color }, content)
      })),
    openLogs && h('div', { class: 'card-foot' },
      btn(t('viewLogs') + ' →', () => openLogs('', point.codes && point), { class: 'primary', id: 'open-logs' })))
}

function replicas(data) {
  const good = data.replicas.filter(r => !r.error)
  return h('section', { class: 'card' },
    h('div', { class: 'card-head' }, h('h2', {}, t('componentMetrics')),
      h('span', { class: 'subtle' }, data.backend === 'prometheus'
        ? t('reportedPods', { n: good.length }) : t('readCoverage', { ok: good.length, total: data.replicas.length }))),
    data.local && h('div', { class: 'card-body' }, note(t('localScope', { total: data.discovered }))),
    !data.replicas.length && h('p', { class: 'empty' }, t('noComponents')),
    data.replicas.map(r => h('div', { class: 'card-body obs-replica' },
      h('div', {}, h('span', { class: r.error ? 'obs-fail' : 'obs-ok' }, components[r.component]), h('code', {}, r.name)),
      r.error ? h('span', { class: 'obs-fail' }, r.error) :
        h('div', { class: 'obs-values' }, Object.entries(r.values || {}).map(([field, n]) =>
          h('span', {}, t('metric_' + field), h('b', {}, number(n))))))),
    h('div', { class: 'card-foot' }, note(t('replicaHint')), note(readCost(data))))
}

function readinessCard(snapshot, openAnalysis) {
  return h('section', { class: 'card obs-readiness' },
    h('div', { class: 'card-head' }, h('h2', {}, t('componentReady')),
      note(t('updatedAt', { time: clock(snapshot.at) })),
      btn(t('analyze') + ' →', openAnalysis, { class: 'compact' })),
    Object.keys(snapshot.components).length
      ? h('div', { class: 'card-body obs-ready-grid' }, Object.entries(components).map(([key, name]) => {
        const entry = snapshot.components[key]
        if (!entry) return
        const { ready, total } = entry
        return h('div', { class: ready < total ? 'obs-fail' : 'obs-ok' },
          h('span', {}, name), h('b', {}, ready + ' / ' + total),
          h('meter', { value: ready, max: total, 'aria-label': name }))
      }))
      : h('p', { class: 'empty' }, t('noReadyComponents')))
}

export function overview(session, render, openLogs, openAnalysis) {
  let active, timer, busy, data, error, selected, readiness, readinessError
  async function loadPods() {
    try {
      readiness = (await api('readiness')).data
      readinessError = undefined
    } catch (e) {
      readinessError = e
    }
    if (active) render()
  }
  async function load() {
    if (busy || !active || document.hidden) return
    clearTimeout(timer)
    busy = true
    const pods = loadPods()
    try {
      if (session.metrics) data = (await api('metrics')).data
      error = undefined
    } catch (e) {
      error = e
    } finally {
      await pods
      busy = false
      if (active && !document.hidden) {
        render()
        if (!error && data) timer = setTimeout(load, data.interval * 1000)
      }
    }
  }
  function activate(visible) {
    active = visible
    clearTimeout(timer)
    if (active && !document.hidden) void load()
  }
  document.addEventListener('visibilitychange', () => activate(active))

  function display() {
    const history = data.history
    const index = history.findIndex(p => p.at === selected)
    const current = index < 0 ? history.length - 1 : index
    const point = history[current]
    const valid = history.filter(p => p.codes)
    const choose = i => {
      selected = i === history.length - 1 ? undefined : history[i].at
      render()
    }
    const gatewayOK = data.replicas.some(r => r.component === 'gateway' && !r.error)
    const empty = t(!point.gateways ? 'noGateway' : gatewayOK ? 'waitingSample' : 'noInterval')
    return [
      h('div', { class: 'obs-meta' },
        h('strong', {}, point.codes ? intervalLabel(point) : empty),
        point.codes && h('span', { class: point.contributing < point.gateways ? 'obs-fail' : '' },
          t('sampleCoverage', { ok: point.contributing, total: point.gateways })),
        h('span', {}, t('sampleRate', { n: data.interval, retention: number(data.retention / 60) }))),
      indicators(point),
      h('div', { class: 'obs-columns' },
        h('section', { class: 'card obs-trend' },
          h('div', { class: 'card-head' }, h('h2', {}, t('errorTrend')),
            h('div', { class: 'obs-legend' }, h('span', { class: 'obs-client' }, '4xx'), h('span', { class: 'obs-server' }, '5xx'))),
          valid.length ? trend(history, current, choose) : h('p', { class: 'empty' }, empty),
          h('div', { class: 'card-foot' }, note(t('trendHint')),
            valid.length > 0 && h('select', { id: 'interval-choice', 'aria-label': t('selectInterval'),
              onchange: e => choose(Number(e.target.value)) },
              history.map((p, i) => (p.codes || i === history.length - 1) &&
                h('option', { value: i, selected: current === i }, i === history.length - 1 ? t('latest') : intervalLabel(p))).reverse()))),
        breakdown(point, session.logs && openLogs)),
      replicas(data)
    ]
  }

  function page() {
    return h('div', { class: 'overview obs-page' },
      h('div', { class: 'obs-title' },
        h('div', {}, h('h1', {}, t('metrics')), note((data ? (data.backend === 'prometheus' ? 'Prometheus' : 'Direct Metrics') + '  ·  ' : '') + session.systemNamespace)),
        h('div', { class: 'actions' }, data && note(t('updatedAt', { time: clock(data.at) })),
          btn(t(error || readinessError ? 'retry' : 'refresh'), load, { id: 'refresh-metrics', disabled: busy }))),
      notices(readinessError),
      readiness && readinessCard(readiness, openAnalysis),
      !readiness && !readinessError && note(t('listing')),
      notices(error),
      session.metrics ? (data ? display() : !error && readiness && note(t('listing'))) : note(t('overviewNoMetrics')))
  }
  return { page, activate }
}
