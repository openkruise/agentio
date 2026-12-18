import { btn, code, details, h, note, pill, t } from './common.js'

function matchText(group) {
  const paths = (group.paths || []).map(({ type, value }) =>
    type === 'Exact' ? value : (type || 'Prefix') + ' ' + value
  )
  return [
    group.domains?.join(', '),
    [group.methods?.join(', '), paths.join(', ')].filter(Boolean).join(' '),
    ...(group.ports?.length ? [t('inlinePorts') + ' ' + group.ports.join(', ')] : []),
    group.schemes?.join(', '),
    ...['headers', 'queryParams'].flatMap((key) =>
      (group[key] || []).map(({ name, type, value }) => [key, name, type || '=', value].join(' '))
    )
  ]
    .filter(Boolean)
    .join(' · ')
}

function actionText(actions) {
  return Object.entries(actions)
    .flatMap(([key, value]) => {
      if (key === 'block') return t('state_blocked') + ' · HTTP ' + (value.statusCode || 403)
      if (key === 'bypass') return value ? t('inlineBypass') : []
      if (key === 'headerManipulation')
        return [
          ...(value.set || []).map(({ name }) => t('inlineSet') + ' ' + name),
          ...(value.remove || []).map((name) => t('inlineRemove') + ' ' + name)
        ]
      return key
    })
    .join(' · ')
}

export function inlineRulesPanel(profiles, trace, expanded, render) {
  const rows = profiles.flatMap(({ policy, index }) =>
    (policy.body?.rules || []).map((rule, position) => {
      const id = index + '-' + position
      const hit = trace?.steps.find(
        (s) =>
          s.policy === index &&
          s.rule === rule.name &&
          ['matched', 'blocked', 'bypass', 'runtime'].includes(s.outcome) &&
          s.match != null
      )
      const open = expanded.has(id)
      const toggle = () => {
        if (expanded.has(id)) expanded.delete(id)
        else expanded.add(id)
        render()
        document.getElementById('inline-' + id)?.focus({ preventScroll: true })
      }
      return h(
        'tbody',
        { class: hit ? 'inline-hit outcome-' + hit.outcome : '' },
        h(
          'tr',
          { class: 'inline-summary', onclick: toggle },
          h(
            'th',
            { scope: 'row' },
            btn([rule.name, hit && pill(hit.outcome === 'matched' ? t('inlineHit') : t('state_' + hit.outcome))], null, {
              id: 'inline-' + id,
              'aria-expanded': String(open)
            })
          ),
          h('td', { 'data-label': t('field_match') }, rule.match.map(matchText).join(' ' + t('inlineOr') + ' ')),
          h('td', { 'data-label': t('field_actions') }, actionText(rule.actions)),
          h('td', { 'aria-hidden': 'true' }, open ? '⌄' : '›')
        ),
        open && h('tr', {}, h('td', { colspan: '4', class: 'inline-yaml' }, code(rule, undefined, 'YAML')))
      )
    })
  )
  const projections = profiles.map(({ policy }) => policy.body).filter(Boolean)
  const connection = projections.flatMap((body) =>
    ['sniPolicy', 'tcpPolicy'].filter((k) => body[k]?.rules?.length).map((k) => ({ [k]: body[k] }))
  )
  return h(
    'section',
    { class: 'inline-inspector' },
    h(
      'div',
      { class: 'card-body heading-row' },
      h('h3', {}, t('inlineRules')),
      h('span', { class: 'count' }, t('inlineCount', { n: rows.length }))
    ),
    rows.length
      ? h(
          'table',
          { class: 'inline-table' },
          h(
            'thead',
            {},
            h(
              'tr',
              {},
              ...['inlineName', 'field_match', 'field_actions'].map((key) => h('th', { scope: 'col' }, t(key))),
              h('th', {})
            )
          ),
          rows
        )
      : h('p', { class: 'card-body note' }, t(connection.length ? 'inlineNoHttp' : 'noInline')),
    connection.length > 0 && details(t('inlineConnection'), code(connection, undefined, 'YAML'))
  )
}
