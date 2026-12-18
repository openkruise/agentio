import { api, btn, code, differences, formatPicker, h, locale, note, notices, select, sourceFormat, sourceTools, t } from './common.js'

const groups = [
  ['configRoutes', ['egressPolicies']],
  ['configMetadata', ['sandboxIgnoredLabels']],
  ['configGatewayAccess', ['egressGateways', 'egressAuthorization']],
  ['configProcessing', ['sandboxExtProc', 'additionalExtProcs']],
  ['configExtensions', ['extensionProviders', 'defaultProviders']],
  ['configIdentities', ['trustedEPEIdentities']]
]
const knownFields = new Set(groups.flatMap(([, keys]) => keys))

function routeAction(rule, gateways) {
  const action = rule.policy ?? 'PASSTHROUGH'
  const labels = { PASSTHROUGH: 'configDirect', GATEWAY: 'configViaGateway', DENY: 'configLegacyDeny' }
  const target = rule.gateway
  const gateway = gateways?.find(g => {
    const service = g.name + '.' + g.namespace
    return g.name && g.namespace && (target?.service === service || target?.service === service + '.svc' ||
      target?.service?.startsWith(service + '.svc.'))
  })
  const label = target?.service + (target?.port ? ':' + target.port : '')
  return [
    h('span', { class: 'config-route-action' },
      h('strong', {}, labels[action] ? t(labels[action]) : String(action)),
      rule.policy == null && h('small', {}, t('configDefault'))),
    labels[action] && h('code', { class: 'config-route-enum' }, action),
    action === 'GATEWAY' && target?.service &&
      (gateway ? related('egressGateways', gateway, label) : h('code', {}, label))
  ]
}

function routeTable(rules, gateways) {
  const hasCIDRs = rules.some((r) => r.matchCidrs?.length)
  const hasPorts = rules.some((r) => r.matchPorts?.length)
  const headers = [
    t('configOrder'), t('configNamespaces'), t(hasCIDRs ? 'configDestinations' : 'configHosts'),
    ...(hasPorts ? [t('configPorts')] : []), t('configForwarding')
  ]
  const values = (entries, empty) => entries?.length ? h('code', {}, entries.join(', ')) : t(empty)
  return h('table', { class: 'config-routes', 'aria-label': t('configRoutes') },
    h('thead', {}, h('tr', {}, headers.map((text) => h('th', { scope: 'col' }, text)))),
    h('tbody', {}, rules.map((rule, index) => {
      const cells = [
        index + 1, values(rule.namespaces, 'configAllNamespaces'),
        values([...(rule.matchHosts || []), ...(rule.matchCidrs || [])], 'configAnyDestination'),
        ...(hasPorts ? [values(rule.matchPorts, 'configAnyPort')] : []), routeAction(rule, gateways)
      ]
      return h('tr', {}, cells.map((value, i) => h('td', { 'data-label': headers[i] }, h('div', {}, value))))
    }))
  )
}

const gatewayTopics = [
  ['HTTP', ['http']], ['TCP', ['tcp', 'tcpPassthrough']],
  ['TLS', ['tls', 'tlsTermination', 'upstreamTrustBundle']],
  ['configConnectionLimits', ['connectRateLimit', 'connectConcurrencyLimit', 'bandwidthLimit']]
]

function gatewaySettings(gateway) {
  const { name, namespace, ...remaining } = gateway
  const sections = []
  for (const [title, keys] of gatewayTopics) {
    const settings = {}
    for (const key of keys) {
      if (!Object.hasOwn(remaining, key)) continue
      settings[key] = remaining[key]
      delete remaining[key]
    }
    if (Object.keys(settings).length) sections.push([title, settings])
  }
  if (Object.keys(remaining).length) sections.push(['configOtherSettings', remaining])
  return sections.length ? sections.map(([title, value]) =>
    h('section', { class: 'config-gateway-section' }, h('h3', {}, t(title)), code(value, undefined, 'YAML'))
  ) : note(t('configGatewayIdentityOnly'))
}

function fieldCount(key, value) {
  if (!Array.isArray(value)) return null
  const unit = { egressPolicies: 'configRuleCount', sandboxIgnoredLabels: 'configLabelCount' }[key]
  return t(unit || 'itemCount', { n: value.length })
}

function entryID(key, entry) {
  return [key, entry.namespace, entry.name].filter(Boolean).join('/')
}

function related(key, entry, label) {
  return btn(label, () => {
    const search = document.getElementById('config-search')
    search.value = ''
    search.dispatchEvent(new Event('input'))
    const target = document.getElementById(entryID(key, entry))
    target.open = true
    target.querySelector('summary').focus()
    target.scrollIntoView({ block: 'center' })
  }, { class: 'rule-link' })
}

export function configuration(render) {
  let snapshot, previous, error, loading = false, view = 'configFields', search = ''
  const expanded = new Map()

  async function load() {
    loading = true
    error = undefined
    render()
    try {
      const result = await api('config')
      previous = snapshot
      snapshot = result.data
    } catch (e) {
      error = e
    } finally {
      loading = false
      render()
    }
  }

  function disclosure(id, title, content) {
    const open = expanded.get(id)
    const node = h('details', { open }, h('summary', {}, title))
    if (open) node.append(content())
    node.addEventListener('toggle', () => {
      if (!node.isConnected) return
      expanded.set(id, node.open)
      if (node.open && node.childElementCount === 1) node.append(content())
    })
    return node
  }

  function fieldValue(key, spec, itemName) {
    const value = spec[key]
    if (Array.isArray(value) && !value.length) return note(t('configEmptyList'))
    if (key === 'egressPolicies') return routeTable(value, spec.egressGateways)
    if (key === 'defaultProviders') {
      const provider = spec.extensionProviders?.find(p => p.name === value.credentialProvider)
      if (provider) return [code(value, undefined, 'YAML'),
        h('div', { class: 'card-foot' }, related('extensionProviders', provider, provider.name + ' →'))]
    }
    if (key === 'sandboxIgnoredLabels' || key === 'trustedEPEIdentities') {
      return h('ul', { class: 'config-values' }, value.map((entry) => h('li', {}, h('code', {}, entry))))
    }
    if (key === 'egressGateways' || key === 'additionalExtProcs' || key === 'extensionProviders') {
      return h('div', { class: 'config-entries' }, value.map((entry, index) => {
        const name = [entry.namespace, entry.name || key + '[' + index + ']'].filter(Boolean).join('/')
        const node = disclosure(itemName + '/' + key + '/' + name, h('code', {}, name),
          () => h('div', { class: 'config-entry-body' },
            key === 'egressGateways' ? gatewaySettings(entry) : code(entry, undefined, 'YAML')))
        node.id = entryID(key, entry)
        return node
      }))
    }
    return code(value, undefined, 'YAML')
  }

  function groupCard(title, keys, spec, itemName) {
    const count = keys.length === 1 ? fieldCount(keys[0], spec[keys[0]]) : t('configFieldCount', { n: keys.length })
    return h('section', { class: 'card config-card' },
      h('div', { class: 'config-title' }, h('h2', {}, t(title)), count && h('small', {}, count)),
      keys.map((key) => h('div', { class: 'config-field' },
        h('code', { class: 'config-key' }, key), h('p', { class: 'config-help' }, t('configHelp_' + key)),
        fieldValue(key, spec, itemName)))
    )
  }

  function fieldView({ spec, metadata }) {
    const sections = []
    for (const [title, keys] of groups) {
      const present = keys.filter((key) => Object.hasOwn(spec, key))
      if (present.length) sections.push(groupCard(title, present, spec, metadata.name))
    }
    const other = Object.entries(spec).filter(([key]) => !knownFields.has(key))
    if (other.length) sections.push(h('section', { class: 'card config-card' },
      h('div', { class: 'config-title' }, h('h2', {}, t('configOtherFields'))),
      code(Object.fromEntries(other), undefined, 'YAML')))
    return h('div', { class: 'config-fields' }, sections.length ? sections : note(t('configEmptySpec')))
  }

  function fields(items) {
    const content = h('div', { class: 'reading' }, items.map(fieldView))
    const cards = Array.from(content.querySelectorAll('.config-card'))
    if (!cards.length) return content
    const empty = note(t('noChoices'))
    const options = cards.map((card, i) => [String(i), card.querySelector('h2').textContent])
    const index = cards.map(card => card.textContent.toLowerCase())
    const jump = select([['', t('jumpGroup')], ...options], '', value => {
      if (!value) return
      const card = cards[Number(value)]
      card.tabIndex = -1
      card.focus({ preventScroll: true })
      card.scrollIntoView({ block: 'start' })
      jump.value = ''
    }, { 'aria-label': t('jumpGroup') })
    function filter() {
      const term = search.trim().toLowerCase()
      cards.forEach((card, i) => {
        card.hidden = jump.options[i + 1].disabled = !index[i].includes(term)
      })
      empty.hidden = cards.some(card => !card.hidden)
    }
    filter()
    return [h('div', { class: 'list-tools' },
      h('input', { id: 'config-search', type: 'search', value: search, 'aria-label': t('configSearch'),
        placeholder: t('configSearch'), oninput: event => { search = event.target.value; filter() } }), jump),
      empty, content]
  }

  function page() {
    const items = snapshot?.items || []
    const toggle = next => {
      view = next
      render()
      document.querySelector('.config-tools [aria-pressed=true]').focus({ preventScroll: true })
    }
    const timestamp = value => new Date(value.generatedAt).toLocaleString(locale)
    const specs = value => Object.fromEntries(value.items.map(({ metadata, spec }) => [metadata.name, spec]))
    return h('div', { class: 'reading config-page' },
      h('div', { class: 'config-heading' },
        h('div', {}, h('h1', {}, t('config')), note(t('configIntro')),
          snapshot && h('div', { class: 'meta' },
            h('span', { class: 'pill ' + (snapshot.synced ? 'state-passed' : 'state-waiting') },
              t(snapshot.synced ? 'synced' : 'waiting')),
            h('time', { datetime: snapshot.generatedAt }, timestamp(snapshot)))),
        h('div', { class: 'actions config-tools' },
          h('div', { class: 'segments', role: 'group', 'aria-label': t('config') },
            ['configFields', 'configRaw', 'changes'].map(key => btn(t(key, { format: sourceFormat }), () => toggle(key),
              { 'aria-pressed': String(view === key), disabled: key === 'changes' && !previous }))),
          btn([h('span', { 'aria-hidden': 'true' }, '↻'), ' ' + t('refresh')], () => void load(), { disabled: loading }))),
      ...notices(error),
      error && snapshot && note(t('configLastSnapshot')),
      snapshot && !snapshot.synced && h('p', { class: 'notice', role: 'status' }, t('unsynced')),
      snapshot?.failures?.map(f => h('div', { class: 'notice problem' }, h('code', {}, f.key), h('p', {}, f.message))),
      loading && note(t('listing')),
      view === 'changes' ? differences(specs(previous), specs(snapshot), timestamp(previous), timestamp(snapshot)) :
        !items.length ? snapshot?.synced && h('p', { class: 'empty' }, t('noConfig')) :
        view === 'configFields' ? fields(items) :
          items.map(({ spec, metadata }, i) => h('section', { class: 'card', id: 'config-source-' + i },
            h('div', { class: 'card-head' }, h('h2', {}, metadata.name),
              h('div', { class: 'actions' }, sourceTools('#config-source-' + i), formatPicker(render))), code(spec)))
    )
  }
  return { load, page }
}
