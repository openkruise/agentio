import { api, btn, code, formatPicker, h, note, notices, sourceFormat, t } from './common.js'

const groups = [
  ['configRoutes', ['egressPolicies']],
  ['configMetadata', ['sandboxIgnoredLabels']],
  ['configGatewayAccess', ['egressGateways', 'egressAuthorization']],
  ['configProcessing', ['sandboxExtProc', 'additionalExtProcs']],
  ['configExtensions', ['extensionProviders', 'defaultProviders']],
  ['configIdentities', ['trustedEPEIdentities']]
]
const knownFields = new Set(groups.flatMap(([, keys]) => keys))

function routeAction(rule) {
  const action = rule.policy ?? 'PASSTHROUGH'
  const labels = { PASSTHROUGH: 'configDirect', GATEWAY: 'configViaGateway', DENY: 'configLegacyDeny' }
  const target = rule.gateway
  return [
    h('span', { class: 'config-route-action' },
      h('strong', {}, labels[action] ? t(labels[action]) : String(action)),
      rule.policy == null && h('small', {}, t('configDefault'))),
    labels[action] && h('code', { class: 'config-route-enum' }, action),
    action === 'GATEWAY' && target?.service &&
      h('code', {}, target.service + (target.port ? ':' + target.port : ''))
  ]
}

function routeTable(rules) {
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
        ...(hasPorts ? [values(rule.matchPorts, 'configAnyPort')] : []), routeAction(rule)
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
  return t(unit || 'configItemCount', { n: value.length })
}

export function configuration(render) {
  let snapshot, error, loading = false, raw = false
  const expanded = new Map()

  async function load() {
    loading = true
    error = undefined
    render()
    try {
      snapshot = (await api('config')).data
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

  function fieldValue(key, value, itemName) {
    if (Array.isArray(value) && !value.length) return note(t('configEmptyList'))
    if (key === 'egressPolicies') return routeTable(value)
    if (key === 'sandboxIgnoredLabels' || key === 'trustedEPEIdentities') {
      return h('ul', { class: 'config-values' }, value.map((entry) => h('li', {}, h('code', {}, entry))))
    }
    if (key === 'egressGateways' || key === 'additionalExtProcs' || key === 'extensionProviders') {
      return h('div', { class: 'config-entries' }, value.map((entry, index) => {
        const name = [entry.namespace, entry.name || key + '[' + index + ']'].filter(Boolean).join('/')
        return disclosure(itemName + '/' + key + '/' + name, h('code', {}, name),
          () => h('div', { class: 'config-entry-body' },
            key === 'egressGateways' ? gatewaySettings(entry) : code(entry, undefined, 'YAML')))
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
        fieldValue(key, spec[key], itemName)))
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

  function page() {
    const items = snapshot?.items || []
    const toggle = (next) => {
      raw = next
      render()
      document.querySelector('.config-tools [aria-pressed=true]').focus({ preventScroll: true })
    }
    return h('div', { class: 'reading config-page' },
      h('div', { class: 'config-heading' },
        h('div', {}, h('h1', {}, t('config')), note(t('configIntro'))),
        h('div', { class: 'actions config-tools' },
          h('div', { class: 'segments', role: 'group', 'aria-label': t('config') },
            btn(t('configFields'), () => toggle(false), { 'aria-pressed': String(!raw) }),
            btn(t('configRaw', { format: sourceFormat }), () => toggle(true), { 'aria-pressed': String(raw) })),
          btn([h('span', { 'aria-hidden': 'true' }, '↻'), ' ' + t('refresh')], () => void load(), { disabled: loading }))),
      ...notices(error),
      error && snapshot && note(t('configLastSnapshot')),
      snapshot?.failures?.map((f) => h('div', { class: 'notice problem' }, h('code', {}, f.key), h('p', {}, f.message))),
      loading && note(t('listing')),
      snapshot && !items.length && h('p', { class: 'empty' }, t('noConfig')),
      raw && items.length > 0
        ? h('section', { class: 'card' },
            h('div', { class: 'card-head' }, h('h2', {}, t('configObject')), formatPicker(() => {
              render()
              document.querySelector('.config-page .source-format').focus({ preventScroll: true })
            })),
            items.map(({ spec, metadata }) => h('section', {},
              h('div', { class: 'card-caption' }, [metadata.namespace, metadata.name].filter(Boolean).join('/')), code(spec))))
        : items.map(fieldView)
    )
  }
  return { load, page }
}
