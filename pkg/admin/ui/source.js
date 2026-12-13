import { btn, code, differences, equal, formatPicker, h, labelFor, note, notices, parseJSON, sourceTools, t } from './common.js'

const native = 'agents.kruise.io/security-profile'
const legacy = 'agents.kruise.io/security-rules'
const e2b = 'agents.kruise.io/e2b-network'

// The current annotations can be invalid while the last good publication is still in use.
export function sourceTarget(policy, step, live) {
  const published = policy.body
  const sandbox = policy.kind === 'Sandbox'
  const rule = step?.rule
  const current = sandbox || policy.kind === 'AgentioConfig' ? live : live?.spec
  if (!rule) {
    if (policy.kind.endsWith('SecurityProfile') && published && (published.rules?.length || current?.rules?.length))
      return { published, current, comparable: [published.rules || [], current?.rules || []], hint: 'httpRulesOnly' }
    return { published, current, hint: 'projectionHint' }
  }
  const target = step.tcp ? published?.tcpPolicy?.rules : published?.rules?.find(r => r.name === rule)
  if (!live) return { published: target }
  let spec = current, path = 'spec'
  if (sandbox) {
    path = Object.hasOwn(live, native) ? native : legacy
    if (path === native || live[path]) {
      try {
        const parsed = parseJSON(live[path])
        spec = path === legacy ? { rules: parsed } : parsed
      } catch (error) {
        if (!(error instanceof SyntaxError)) throw error
        return { published: target, current: live[path], hint: 'invalidAnnotation', path }
      }
      if (!spec || typeof spec !== 'object' || Array.isArray(spec) ||
          ['rules', 'tcpRules'].some(k => Object.hasOwn(spec, k) &&
            (!Array.isArray(spec[k]) || spec[k].some(r => typeof r?.name !== 'string' || !Array.isArray(r.match))))) {
        return { published: target, current: live[path], hint: 'invalidAnnotation', path }
      }
    } else spec = {}
    if (Object.hasOwn(live, e2b) && (step.tcp ||
        (rule.startsWith('agentio-e2b-') && !spec.rules?.some(r => r.name === rule)))) {
      try {
        const network = parseJSON(live[e2b])
        if (!network || typeof network !== 'object' || Array.isArray(network))
          return { published: target, current: live[e2b], hint: 'invalidAnnotation', path: e2b }
        if (step.tcp) return { published: target, current: { tcpRules: spec.tcpRules, [e2b]: network },
          hint: 'tcpHint', path: spec.tcpRules?.length ? native + '.tcpRules + ' + e2b : e2b }
        return { published: target, current: network, hint: 'generatedRule', path: e2b }
      } catch (error) {
        if (!(error instanceof SyntaxError)) throw error
        return { published: target, current: live[e2b], hint: 'invalidAnnotation', path: e2b }
      }
    }
  }
  if (step.tcp) return { published: target, current: spec.tcpRules ?? spec, path: path + '.tcpRules',
    hint: spec.tcpRules?.length ? 'tcpHint' : 'currentRuleMissing' }
  const index = spec.rules?.findIndex(r => r.name === rule) ?? -1
  if (index < 0) return { published: target, current: spec, hint: 'currentRuleMissing' }
  const source = spec.rules[index]
  return { published: target, current: source, comparable: [target, source],
    path: path + (path === legacy ? '' : '.rules') + '[' + index + ']',
    liveHint: equal(target, source) ? 'sameRule' : 'sourceDifference' }
}

export function ruleSource({ policy, step, view, live, error, snapshot, field, onView, onField, render, sandboxButton, open }) {
  const head = h('div', { class: 'card-head' }, h('h2', {}, t('source')))
  const card = h('aside', { class: 'card', id: 'rule-source', tabindex: '-1' }, head)
  if (!policy) {
    card.append(h('p', { class: 'empty' }, t('noSource')))
    return card
  }
  const info = sourceTarget(policy, step, live)
  const current = view !== 'publishedSource'
  const diff = view === 'compare'
  const target = current ? info.current : info.published
  const replaced = open && live && policy.uid && live.uid !== policy.uid
  const hint = diff ? info.hint : step?.rule && (info.liveHint || info.hint)
  const tools = h('div', { class: 'actions' })
  head.append(tools)
  card.append(h('div', { class: 'card-body actions' },
    h('div', { class: 'segments' }, ['publishedSource', 'liveSource', 'compare'].map(key =>
      btn(t(key), () => onView(key), { 'aria-pressed': String(view === key) }))), sandboxButton),
    h('div', { class: 'card-caption' }, [policy.kind, policy.namespace, policy.name, step?.tcp ? t('tcpCheck') : step?.rule].filter(Boolean).join(' / ')))
  if (current && error) {
    card.append(...notices(error), btn(t('retry'), () => onView(view), { class: 'compact retry' }))
  } else if (current && !live) {
    card.append(h('div', { class: 'card-body' }, note(t('listing'))))
  } else if (target === undefined) {
    card.append(h('div', { class: 'card-body' }, note(t('missingSource'))))
  } else {
    if (current && (info.path || hint || replaced)) card.append(h('div', { class: 'source-note' },
      info.path && note(t('sourceLocation') + ' · ' + info.path),
      replaced && h('strong', {}, t('replaced')),
      !replaced && hint && note(t(hint))))
    if (diff) {
      card.append(h('div', { class: 'source-diff' },
        h('div', { class: 'meta' }, t('snapshot'), h('code', {}, snapshot)),
        open && h('div', { class: 'meta' }, 'UID', h('code', {}, replaced ? policy.uid + ' → ' + live.uid : live.uid),
          t('generation'), h('code', {}, live.generation)),
        info.comparable && !replaced ? differences(...info.comparable, t('publishedSource'), t('liveSource')) :
          [h('h3', {}, t('publishedSource')), info.published === undefined ? note(t('missingSource')) : code(info.published),
            h('h3', {}, t('liveSource')), code(target)]))
    } else {
      tools.append(sourceTools('#rule-source'))
      if (typeof target !== 'string') tools.append(formatPicker(render))
      const match = !current && step?.match != null ? step.match : undefined
      card.append(code(target, field, undefined, match))
      if (step?.rule && !step.tcp && (current ? info.comparable : info.published)) {
        const clauses = match == null ? target.match : [target.match[match]]
        const pins = ['match', 'methods', 'paths', 'actions'].filter(key =>
          target[key] || clauses?.some(m => m?.[key]))
        if (pins.length) card.append(h('div', { class: 'card-foot tokens' },
          h('span', { class: 'subtle' }, match == null ? t('fields') : t('matchGroup', { n: match })),
          pins.map(key => btn(labelFor('field', key), () => onField(key), { 'aria-pressed': String(field === key) }))))
      }
    }
  }
  if (open) card.append(h('div', { class: 'card-foot' }, btn(t('openPolicy') + ' ↗', open, { class: 'compact' })))
  return card
}
