import { api, btn, h, input, labelFor, locale, note, notices, query, select, t } from './common.js'
import { clock } from './overview.js'
import { logScope } from './logs.js'
import { picker } from './picker.js'

function publicationState(state) {
  const tone = state === 'published' ? 'state-passed' : state ? 'state-waiting' : ''
  return h('span', { class: 'pill ' + tone }, state ? labelFor('state', state) : t('conditionStatus_Unknown'))
}

function phase(row) {
  return h('span', { class: 'resource-phase ' + (row.ready ? 'obs-ok' : 'subtle') }, row.phase,
    row.phase === 'Running' && !row.ready && ' · ' + t('notReady'))
}

export function podSample(records, workload) {
  const rows = records.filter(r => r.workload === workload)
  const responses = rows.filter(r => r.code != null)
  return {
    total: rows.length, blocked: rows.filter(r => r.outcome === 'blocked').length,
    errors: responses.filter(r => r.code >= 500 && r.code < 600).length, responses: responses.length
  }
}

function logCard(workload, openLogs) {
  const content = h('div', { class: 'card-body stack' }, note(t('podLogScope', { workload })))
  let sample
  const read = btn(t('readSample'), async () => {
    read.disabled = true
    read.textContent = t('listing')
    try {
      sample = (await api('logs')).data
      if (!sample.replicas.some(r => !r.error)) {
        content.replaceChildren(note(t(sample.replicas.length ? 'logsUnavailable' : 'noLogPods')))
        return
      }
      const { total, blocked, errors, responses } = podSample(sample.records, workload)
      const rate = responses ? (errors * 100 / responses).toFixed(1) + '%' : '—'
      content.replaceChildren(
        note(t('podLogScope', { workload })),
        h('div', { class: 'resource-sample' }, [[t('logCount'), total], [t('epeBlocks'), blocked], ['HTTP 5xx', rate]]
          .map(([k, v]) => h('div', {}, h('span', { class: 'subtle' }, k), h('b', {}, v)))),
        note(logScope(sample) + ' · ' + clock(sample.at)),
        (sample.sampled || sample.truncated || sample.replicas.some(r => r.error || r.truncated)) ? note(t('partialLogs')) : ''
      )
    } catch (e) {
      sample = undefined
      content.replaceChildren(...notices(e))
    } finally {
      read.disabled = false
      read.textContent = t(sample ? 'refresh' : 'retry')
    }
  }, { class: 'compact' })
  return h('section', { class: 'card' },
    h('div', { class: 'card-head' }, h('h2', {}, t('podSample')), read), content,
    h('div', { class: 'card-foot' }, btn(t('viewLogs') + ' →', () => openLogs(workload, sample), { class: 'compact' })))
}

export function resourceBrowser(kind, session, render, changePage, sync, openLogs) {
  const pod = kind === 'workloads'
  const endpoint = 'resources/' + kind
  let namespace = session.namespace, search = '', status = '', state = '', sort = '', number = 1, name = ''
  let data, error, busy, detail, detailError, timer, listVersion = 0, detailVersion = 0

  function selection() {
    return {
      namespace, ...(search && { q: search }), ...(status && { status }), ...(state && { state }),
      ...(sort && { sort }), ...(number > 1 && { p: number }), ...(name && { name })
    }
  }

  async function load(refresh = false) {
    clearTimeout(timer)
    const version = ++listVersion
    busy = true
    error = undefined
    sync(false)
    render()
    try {
      const result = await api(endpoint + query({ namespace, q: search, status, state, sort, page: number, refresh }))
      if (version !== listVersion) return
      data = result.data
      number = data.page
      sync(false)
    } catch (e) {
      if (version !== listVersion) return
      error = !pod && e.status?.code === 404 ? new Error(t('sandboxUnavailable')) : e
      data = undefined
    }
    if (version === listVersion) {
      busy = false
      render()
    }
  }

  async function inspect(next, push = false) {
    const version = ++detailVersion
    name = next
    detail = detailError = undefined
    sync(push)
    render()
    try {
      const result = await api(endpoint + '/' + encodeURIComponent(name) + query({ namespace }))
      if (version === detailVersion) detail = result.data
    } catch (e) {
      if (version === detailVersion) detailError = e
    }
    if (version === detailVersion) render()
  }

  function filters() {
    const reset = () => {
      number = 1
      void load()
    }
    const states = ['published', 'unpublished', ...(pod ? [] : ['unbound', 'workloadUnavailable', 'ambiguous', 'sourceChanged'])]
    const hint = t(pod ? 'findWorkload' : 'findResourceSandbox')
    return h('div', { class: 'card-body obs-filters' },
      input(search, value => {
        search = value
        clearTimeout(timer)
        timer = setTimeout(reset, 250)
      }, { id: 'resource-search', type: 'search', placeholder: hint, 'aria-label': hint,
        onkeydown: e => { if (e.key === 'Enter' && !e.isComposing) reset() } }),
      select([['', t('allReadiness')], ['ready', t('resourceReady')], ['notReady', t('notReady')]],
        status, value => { status = value; reset() }, { 'aria-label': t('allReadiness') }),
      select([['', t('allPublications')], ...states.map(k => [k, labelFor('state', k)])],
        state, value => { state = value; reset() }, { 'aria-label': t('publicationStatus') }),
      btn(t('resetLogs'), () => { search = status = state = sort = ''; reset() },
        { disabled: !search && !status && !state && !sort }))
  }

  function stats() {
    const stat = (key, field, tone = '') => {
      const count = data.unavailable && !['total', 'ready'].includes(field) ? '—' : data.counts[field] || 0
      return h('div', {}, t(key), h('div', { class: 'obs-number ' + (count > 0 ? tone : '') }, count.toLocaleString(locale)))
    }
    return h('section', { class: 'card obs-stats' },
      stat(pod ? 'podTotal' : 'sandboxTotal', 'total'), stat('resourceReady', 'ready', 'obs-ok'),
      pod ? stat('hasSandboxes', 'linked') : stat('unboundCount', 'unbound', 'analysis-warn'),
      stat('state_published', 'published'))
  }

  function boundPod(item) {
    if (!item.workloadName) return item.state === 'unbound' ? t('unboundCount') : '—'
    const target = item.workloadNamespace
    return btn((target === namespace ? '' : target + '/') + item.workloadName, () =>
      changePage('workloads', { namespace: target, name: item.workloadName }), { class: 'rule-link' })
  }

  function sortNames() {
    sort = sort === 'desc' ? '' : 'desc'
    number = 1
    void load()
  }

  function table() {
    const keys = pod ? ['workloadName', 'runtimeStatus', 'Pod IP', 'relatedSandboxes', 'publicationStatus', 'resourceAction']
      : ['sandbox', 'runtimeStatus', 'workload', 'inlineRules', 'publicationStatus', 'resourceAction']
    const labels = keys.map(key => t(key))
    const descending = sort === 'desc'
    const heading = h('tr', {}, labels.map((label, i) => i ? h('th', { scope: 'col' }, label) :
      h('th', { scope: 'col', 'aria-sort': descending ? 'descending' : 'ascending' },
        btn(label + (descending ? ' ↓' : ' ↑'), sortNames, { class: 'resource-sort' }))))
    const rows = data.rows.map(row => {
      const show = () => inspect(row.name, true)
      const cells = [
        btn(row.name, show, { class: 'resource-name', id: 'resource-' + row.name }),
        phase(row), pod ? h('code', {}, row.ip || '—') : boundPod(row),
        !row.state ? '—' : pod ? row.sandboxes || 0 :
          ['unpublished', 'ambiguous', 'sourceChanged'].includes(row.state) ? '—' : row.inlineRules || 0,
        publicationState(row.state), btn(t('resourceDetails') + ' →', show, { class: 'compact' })
      ]
      return h('tr', {}, cells.map((cell, i) => h('td', { 'data-label': labels[i] }, cell)))
    })
    return h('table', { class: 'policy-table resource-table', 'aria-label': t(kind) },
      h('thead', {}, heading), h('tbody', {}, rows))
  }

  function results() {
    const flip = delta => {
      number += delta
      void load()
      document.getElementById('resource-list').scrollIntoView({ block: 'start' })
    }
    const start = data && (number - 1) * data.pageSize
    return h('section', { class: 'card', id: 'resource-list', 'aria-busy': String(busy) },
      h('div', { class: 'card-head' }, h('h2', {}, t(pod ? 'podList' : 'sandboxList')),
        data && h('div', { class: 'actions' },
          note(t('resourceMatches', { n: data.total.toLocaleString(locale) })),
          btn(t('sortName') + (sort === 'desc' ? ' ↓' : ' ↑'), sortNames, { class: 'compact resource-mobile-sort' }))),
      filters(),
      busy ? h('p', { class: 'card-body note', role: 'status' }, t('listing')) :
        error ? notices(error) : data.rows.length ? table() :
          h('p', { class: 'empty' }, t(data.counts.total ? 'noResourceMatches' : pod ? 'noWorkloads' : 'noSandbox')),
      !busy && data && data.total > data.pageSize && h('div', { class: 'card-foot' },
        h('span', { class: 'count' }, (start + 1) + ' – ' + (start + data.rows.length) + ' / ' + data.total),
        h('div', { class: 'actions' },
          btn(t('previous'), () => flip(-1), { class: 'compact', disabled: !start }),
          btn(t('next'), () => flip(1), { class: 'compact', disabled: start + data.rows.length >= data.total }))))
  }

  function details() {
    const { resource, publication, policies, labels, node, account, created, unavailable } = detail
    const target = pod ? namespace + '/' + name : publication?.workloadName &&
      publication.workloadNamespace + '/' + publication.workloadName
    const item = (key, value) => [h('dt', {}, key), h('dd', {}, value || '—')]
    const tags = Object.entries(labels || {})
    const linked = publication?.sandboxes || []
    const references = policies?.map(p => {
      const type = session.resources.find(r => r.kind === p.kind)
      return h('li', {}, btn([
        h('span', { class: 'row-main' }, p.name, h('small', {}, [p.kind, p.namespace].filter(Boolean).join(' / '))),
        !p.available && h('span', { class: 'analysis-warn' }, t('state_missingReference')),
        h('span', { class: 'arrow' }, '↗')
      ], () => type ? changePage('policies', { resource: type.resource, ...(type.namespaced && { namespace: p.namespace }), name: p.name })
        : changePage('config'), { class: 'row' }))
    })
    return [
      h('div', { class: 'actions' },
        btn(t('diagnosis') + ' →', () => changePage('diagnosis',
          pod ? { namespace, workload: name, scope: 'workload' } : { namespace, sandbox: name }), { class: 'primary' }),
        btn(t('analyze'), () => changePage('analyze', { namespace }))),
      h('section', { class: 'card obs-detail' },
        h('div', { class: 'card-head' }, h('h2', {}, t('resourceInfo')), phase(resource)),
        h('div', { class: 'card-body' },
          h('dl', {}, item(t('namespace'), namespace), item('IP', resource.ip), item(t('resourceNode'), node),
            pod && item('ServiceAccount', account),
            created && item(t('createdAt'), new Date(created).toLocaleString(locale)),
            tags.length > 0 && item(t('podLabels'), h('div', { class: 'tokens' },
              tags.map(([key, value]) => h('code', {}, key + '=' + value))))))),
      unavailable && h('div', { class: 'notice problem', role: 'alert' }, t('publicationUnavailable'), note(unavailable)),
      publication && h('section', { class: 'card' },
        h('div', { class: 'card-head' }, h('h2', {}, t(pod ? 'relatedSandboxes' : 'workload')),
          pod ? h('span', { class: 'count' }, linked.length) :
            ['published', 'unbound', 'workloadUnavailable'].includes(publication.state) &&
              h('span', { class: 'count' }, t('inlineRules') + ' · ' + detail.inlineRules)),
        pod ? linked.length ? h('ul', { class: 'rows resource-tree' }, linked.map(b => h('li', {},
          btn([h('span', { class: 'row-main' }, b.name, h('small', {}, b.namespace)), h('span', { class: 'arrow' }, '→')],
            () => changePage('sandboxes', { namespace: b.namespace, name: b.name }), { class: 'row' }))))
          : h('p', { class: 'card-body note' }, t('noBindings'))
          : h('div', { class: 'card-body' }, target ? boundPod(publication) : labelFor('state', publication.state))),
      publication && h('section', { class: 'card' },
        h('div', { class: 'card-head' }, h('h2', {}, t('attached')), publicationState(publication.state)),
        publication.failures?.length > 0 && h('p', { class: 'card-body analysis-warn' }, t('retained')),
        references.length ? h('ul', { class: 'rows' }, references) : h('p', { class: 'card-body note' }, t('noAttached')),
        h('div', { class: 'card-foot' }, note(publication.replica + ' · ' + publication.snapshotVersion))),
      session.logs && target && logCard(target, openLogs)
    ]
  }

  function drawer() {
    const close = () => {
      const previous = name
      ++detailVersion
      name = ''
      detail = detailError = undefined
      sync(false)
      render()
      document.getElementById('resource-' + previous)?.focus({ preventScroll: true })
    }
    const dialog = h('dialog', { class: 'resource-drawer', 'aria-labelledby': 'resource-title',
      oncancel: e => { e.preventDefault(); close() }, onclick: e => { if (e.target === dialog) close() } },
      h('div', { class: 'resource-content' },
        h('div', { class: 'resource-heading' },
          h('div', {}, note((pod ? 'Pod' : 'Sandbox') + ' / ' + namespace), h('h2', { id: 'resource-title' }, name)),
          btn('×', close, { 'aria-label': t('close'), autofocus: true })),
        detailError ? [notices(detailError), btn(t('retry'), () => inspect(name))] :
          detail ? details() : note(t('listing'))))
    queueMicrotask(() => { if (dialog.isConnected) dialog.showModal() })
    return dialog
  }

  function page() {
    return h('div', { class: 'obs-page resource-page' },
      h('div', { class: 'obs-title' },
        h('div', {}, h('h1', {}, t(kind)), note(t(pod ? 'podScope' : 'sandboxScope'))),
        h('div', { class: 'obs-filters' },
          picker('resource-namespace', t('namespace'), session.namespaces, namespace, value =>
            changePage(kind, { namespace: value })),
          btn(t(busy ? 'listing' : 'refresh'), () => load(true), { disabled: busy }))),
      notices(session.namespaceError),
      data && stats(),
      data?.unavailable && h('div', { class: 'notice problem', role: 'alert' },
        t('publicationUnavailable'), note(data.unavailable)),
      results(),
      data && h('div', { class: 'obs-meta' },
        note(t('resourceScope')), note(t('updatedAt', { time: clock(data.at) }))),
      name && drawer())
  }

  return {
    page, selection,
    restore(params) {
      clearTimeout(timer)
      ++detailVersion
      namespace = params.get('namespace') || session.namespace
      search = params.get('q') || ''
      status = params.get('status') || ''
      state = params.get('state') || ''
      sort = params.get('sort') || ''
      number = Number(params.get('p')) || 1
      name = params.get('name') || ''
      data = detail = detailError = undefined
      void load()
      if (name) void inspect(name)
    }
  }
}
