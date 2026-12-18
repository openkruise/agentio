import { api, btn, code, formatPicker, h, labelFor, note, notices, pretty, query, select, sourceTools, t } from './common.js'
import { picker } from './picker.js'

const conditionResults = {
  Accepted: { True: 'valid', False: 'invalid' },
  ResolvedRefs: { True: 'passed', False: 'failed' },
  Programmed: { True: 'ready', False: 'notReady' }
}

function controllerStatus(policy, expanded) {
  const rows = (policy.conditions || []).map((c) => {
    const result = conditionResults[c.type]?.[c.status]
    const current = c.observedGeneration != null && c.observedGeneration === policy.generation
    const failed = result && c.status === 'False'
    const tone = !current ? 'waiting' : !result ? 'neutral' : failed ? 'failed' : 'passed'
    const fields = [
      [t('rawCondition'), c.type + ' = ' + c.status],
      [t('conditionReason'), c.reason],
      [t('observedGeneration'), c.observedGeneration],
      [t('lastTransition'), c.lastTransitionTime && h('time', { datetime: c.lastTransitionTime },
        c.lastTransitionTime.replace('T', ' '))]
    ]
    return h('li', {}, h('details', {
      class: 'policy-condition ' + tone,
      open: expanded.get(c.type) ?? (current && failed),
      ontoggle: ({ currentTarget }) => {
        if (currentTarget.isConnected) expanded.set(c.type, currentTarget.open)
      }
    },
      h('summary', {},
        h('span', { class: 'condition-icon', 'aria-hidden': 'true' }, { passed: '✓', failed: '!', waiting: '–', neutral: '·' }[tone]),
        h('span', { class: 'condition-label' }, labelFor('condition', c.type),
          !current && h('small', {}, c.observedGeneration == null
            ? t('unreportedGeneration') : t('previousGeneration', { n: c.observedGeneration }))),
        h('span', { class: 'condition-result' }, result ? t(result) : labelFor('conditionStatus', c.status)),
        h('span', { class: 'condition-chevron', 'aria-hidden': 'true' })
      ),
      h('div', { class: 'condition-detail' },
        c.message && h('p', {}, c.message),
        h('dl', {}, fields.filter(([, value]) => value != null && value !== '').map(([label, value]) =>
          [h('dt', {}, label), h('dd', {}, value)]))
      )
    ))
  })
  return h('section', { class: 'card controller-status', 'aria-labelledby': 'controller-title' },
    h('div', { class: 'card-head' },
      h('h2', { id: 'controller-title' }, t('status')),
      h('span', { class: 'condition-generation' }, t('generation'), h('b', {}, policy.generation))
    ),
    rows.length ? h('ul', { class: 'condition-list' }, rows) : h('p', { class: 'card-body note' }, t('pending'))
  )
}

function summaryState(row) {
  const conditions = (row.conditions || []).filter(c => conditionResults[c.type])
  const current = conditions.filter(c => c.observedGeneration === row.generation)
  if (current.some(c => c.status === 'False')) return 'failed'
  if (current.length && current.length === conditions.length && current.every(c => c.status === 'True')) return 'passed'
  return 'waiting'
}

export function policyBrowser(session, render, loadNamespaces, copyDraft, syncSelection) {
  const expandedConditions = new Map()
  const defaultType = session.resources.find((r) => r.kind === 'SecurityProfile')
  let type = defaultType
  let ns = session.namespace, name = '', names = [], object, schema
  let listError, readError, schemaError, busy = false, schemaBusy = false, version = 0, view = 'spec'
  let table = false, rows = [], search = '', filter = '', offset = 0

  async function open() {
    const ticket = ++version
    expandedConditions.clear()
    object = readError = undefined
    busy = true
    render()
    try {
      const result = await api('policies/' + type.resource + '/' + encodeURIComponent(name) + query({ namespace: ns }))
      if (ticket === version) object = result.data
    } catch (e) {
      if (ticket === version) readError = e
    } finally {
      if (ticket === version) {
        busy = false
        render()
      }
    }
  }

  async function list(refresh = false) {
    const ticket = ++version
    names = []
    rows = []
    offset = 0
    if (refresh) {
      schema = undefined
      if (view === 'schema') void showSchema()
    }
    object = readError = listError = undefined
    busy = true
    render()
    try {
      if (refresh && type.namespaced) await loadNamespaces()
      if (ticket !== version) return
      const result = await api('policies/' + type.resource + query({ namespace: ns, ...(table && { view: 'summary' }) }))
      if (ticket !== version) return
      if (table) {
        const order = ['failed', 'waiting', 'passed']
        rows = result.data.map(row => ({ ...row, state: summaryState(row) }))
        rows.sort((a, b) => order.indexOf(a.state) - order.indexOf(b.state) || a.name.localeCompare(b.name))
      } else {
        names = result.data
        if (!name) name = names[0] || ''
      }
    } catch (e) {
      if (ticket === version) listError = e
    }
    if (ticket !== version) return
    busy = false
    syncSelection()
    if (!table && name) await open()
    else render()
  }

  function chooseType(next) {
    if (next !== type) search = filter = ''
    type = next
    schema = schemaError = undefined
    schemaBusy = false
    view = 'spec'
  }

  async function showSchema() {
    const requested = type
    view = 'schema'
    if (schema || schemaBusy) {
      render()
      return
    }
    schemaError = undefined
    schemaBusy = true
    render()
    try {
      const result = await api('schema/' + type.resource)
      if (requested === type) schema = result.data
    } catch (e) {
      if (requested === type) schemaError = e
    } finally {
      if (requested === type) {
        schemaBusy = false
        render()
      }
    }
  }

  function policyTable() {
    const results = h('div', { class: 'table-results' })
    const pageSize = 30
    function draw(next = 0) {
      offset = next
      const term = search.trim().toLowerCase()
      const visible = rows.filter(row => (!filter || row.state === filter) && row.name.includes(term))
      const columns = [t('object'), t('kind'), t('namespace'), t('priority'), t('status'), t('estimatedCoverage')]
      const body = visible.slice(offset, offset + pageSize).map(row => {
        const coverage = btn(t('countPods'), async ({ currentTarget }) => {
          currentTarget.disabled = true
          currentTarget.textContent = t('listing')
          try {
            const result = await api('policies/' + type.resource + '/' + row.name + query({ namespace: ns, view: 'coverage' }))
            row.count = result.data
          } catch (e) {
            row.error = e
          }
          if (results.isConnected) draw(offset)
        }, { class: 'compact' })
        const values = [
          btn(row.name, () => {
            name = row.name
            table = false
            syncSelection(true)
            void list()
          }, { class: 'rule-link' }),
          type.kind, row.namespace || t('configAllNamespaces'), row.priority ?? '—',
          h('span', { class: 'pill state-' + row.state }, t(row.state)),
          row.count == null ? [coverage, ...notices(row.error)] : row.count + ' Pods'
        ]
        return h('tr', {}, values.map((v, i) => h('td', { 'data-label': columns[i] }, v)))
      })
      results.replaceChildren(visible.length ? h('table', { class: 'policy-table' },
        h('thead', {}, h('tr', {}, columns.map(c => h('th', { scope: 'col' }, c)))), h('tbody', {}, body))
        : note(t('noPolicy')))
      if (visible.length > pageSize) results.append(h('div', { class: 'actions' },
        btn('←', () => draw(offset - pageSize), { disabled: !offset, 'aria-label': t('previous') }),
        h('span', {}, offset + 1 + '–' + Math.min(visible.length, offset + pageSize) + ' / ' + visible.length),
        btn('→', () => draw(offset + pageSize), { disabled: offset + pageSize >= visible.length, 'aria-label': t('next') })))
    }
    draw(offset)
    return h('section', { class: 'card policy-list' },
      h('div', { class: 'card-head' }, h('h2', {}, type.kind),
        !busy && !listError && h('span', { class: 'count' }, t('itemCount', { n: rows.length }))),
      h('div', { class: 'card-body list-tools' },
        h('input', { type: 'search', placeholder: t('object'), 'aria-label': t('object'), value: search,
          oninput: e => { search = e.target.value; draw() } }),
        select(['all', 'failed', 'waiting', 'passed'].map(key => [key === 'all' ? '' : key, t(key)]),
          filter, value => { filter = value; draw() }, { 'aria-label': t('status') })),
      ...notices(type.namespaced && session.namespaceError), ...notices(listError),
      busy ? h('p', { class: 'card-body note' }, t('listing')) : !listError && results)
  }
  function page() {
    const selector = h('div', { class: 'toolbar' },
      picker('policy-kind', t('kind'), session.resources.map((r) => [r.resource, r.kind]), type.resource, (id) => {
        chooseType(session.resources.find((r) => r.resource === id))
        name = ''
        syncSelection(true)
        void list()
      }),
      type.namespaced && picker('policy-namespace', t('namespace'), session.namespaces, ns, (value) => {
        ns = value
        search = filter = ''
        name = ''
        syncSelection(true)
        void list()
      }),
      !table && picker('policy-name', t('object'), names, name, (value) => {
        name = value
        syncSelection(true)
        void open()
      }),
      btn(t('refresh'), () => void list(true), { disabled: busy || schemaBusy }),
      !table && btn(t('copyDraft'), () => copyDraft(type.kind, object), { disabled: busy || !object }),
      btn(t(table ? 'policyDetail' : 'policyList'), () => {
        table = !table
        view = 'spec'
        syncSelection(true)
        void list()
      }, { class: 'view-toggle' })
    )
    const heading = h('div', { class: 'policy-header' },
      h('div', { class: 'object-heading' },
        h('h1', {}, object?.name || t('policies')),
        object && h('div', { class: 'object-meta' },
          h('span', {}, [type.kind, object.namespace].filter(Boolean).join(' · ')),
          h('span', { class: 'pill' }, t('readOnly')))),
      selector)
    if (table) return [heading, policyTable()]
    return [heading, h('div', { class: 'spread policy-spread' },
      h('article', { class: 'reading' },
        ...notices(type.namespaced && session.namespaceError), ...notices(listError || readError),
        busy && note(t('listing')),
        !busy && !object && !listError && !readError && note(t('noPolicy')),
        object && controllerStatus(object, expandedConditions)
      ),
      h('aside', { class: 'card', id: 'policy-source' },
        h('div', { class: 'card-head' }, h('h2', {}, t('policySource')), view === 'spec' && object &&
          h('div', { class: 'actions' }, sourceTools('#policy-source'), formatPicker(render))),
        h('div', { class: 'card-body stack' },
          h('div', { class: 'segments' },
            btn(t('currentSpec'), () => { view = 'spec'; render() }, { 'aria-pressed': String(view === 'spec') }),
            btn('JSON Schema', () => void showSchema(), { 'aria-pressed': String(view === 'schema') })
          ),
          view === 'spec' ? (object ? code(object.spec) : note(t('noSource'))) :
            schemaBusy ? note(t('listing')) : schemaError ? notices(schemaError) :
              h('pre', { class: 'schema-source' }, pretty(schema))
        )
      )
    )]
  }
  return {
    page,
    selection() {
      return { resource: type.resource, ...(type.namespaced && { namespace: ns }), ...(table ? { view: 'list' } : name && { name }) }
    },
    restore(params) {
      const resource = params.get('resource')
      const next = resource ? session.resources.find((r) => r.resource === resource) : defaultType
      chooseType(next || defaultType)
      table = params.get('view') === 'list'
      ns = params.get('namespace') || session.namespace
      name = next ? params.get('name') || '' : ''
      if (!next) {
        ++version
        busy = false
        object = readError = undefined
        names = []
        listError = new Error(t('unknownResource', { resource }))
        render()
        return
      }
      return list()
    }
  }
}
