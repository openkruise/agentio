import { api, btn, code, formatPicker, h, labelFor, note, notices, pretty, query, t } from './common.js'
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
  return h('section', { class: 'section controller-status', 'aria-labelledby': 'controller-title' },
    h('div', { class: 'condition-heading' },
      h('h2', { id: 'controller-title' }, t('status')),
      h('span', { class: 'condition-generation' }, t('generation'), h('b', {}, policy.generation))
    ),
    rows.length ? h('ul', { class: 'condition-list' }, rows) : note(t('pending'))
  )
}

export function policyBrowser(session, render, loadNamespaces, copyDraft) {
  const expandedConditions = new Map()
  let type = session.resources.find((r) => r.kind === 'SecurityProfile')
  let ns = session.namespace, name = '', names = [], object, schema
  let listError, readError, schemaError, busy = false, schemaBusy = false, version = 0, view = 'spec'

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

  async function list(refresh = false, fromSource = false) {
    const ticket = ++version
    names = []
    object = readError = listError = undefined
    busy = true
    render()
    try {
      if (refresh && type.namespaced) await loadNamespaces()
      if (ticket !== version) return
      if (type.namespaced && !fromSource && !session.namespaceError && session.namespaces.length && !session.namespaces.includes(ns)) {
        ns = session.namespaces[0]
        name = ''
      }
      const result = await api('policies/' + type.resource + query({ namespace: ns }))
      if (ticket !== version) return
      names = result.data
      if (!fromSource && !names.includes(name)) name = names[0] || ''
    } catch (e) {
      if (ticket === version) listError = e
    }
    if (ticket !== version) return
    busy = false
    if (name) await open()
    else render()
  }

  function chooseType(kind) {
    type = session.resources.find((r) => r.resource === kind)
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

  function page() {
    const selector = h('div', { class: 'toolbar' },
      picker('policy-kind', t('kind'), session.resources.map((r) => [r.resource, r.kind]), type.resource, (id) => {
        chooseType(id)
        name = ''
        void list()
      }),
      type.namespaced && picker('policy-namespace', t('namespace'), session.namespaces, ns, (value) => {
        ns = value
        name = ''
        void list()
      }),
      picker('policy-name', t('object'), names, name, (value) => { name = value; void open() }),
      btn(t('refresh'), () => void list(true), { disabled: busy }),
      btn(t('copyDraft'), () => copyDraft(type.kind, object), { disabled: busy || !object })
    )
    return [selector, h('div', { class: 'spread' },
      h('article', { class: 'reading' },
        h('div', {}, h('p', { class: 'eyebrow' }, t('readOnly')), h('h1', {}, object?.name || t('policies')),
          object && h('p', { class: 'lede' }, [object.namespace, type.kind].filter(Boolean).join(' / '))),
        ...notices(type.namespaced && session.namespaceError), ...notices(listError || readError),
        busy && note(t('listing')),
        !busy && !object && !listError && !readError && note(t('noPolicy')),
        object && controllerStatus(object, expandedConditions)
      ),
      h('aside', { class: 'card' },
        h('div', { class: 'card-head' }, h('h2', {}, t('policySource')), view === 'spec' && object && formatPicker(render)),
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
  return { page, start: list, fromSource(kind, namespace, selection) {
    chooseType(kind)
    ns = namespace
    name = selection
    void list(false, true)
  } }
}
