import {
  api,
  btn,
  code,
  details,
  equal,
  field,
  formatPicker,
  h,
  input,
  labelFor,
  note,
  notices,
  parseJSON,
  pill,
  pretty,
  query,
  t,
  textarea
} from './common.js'
import { picker } from './picker.js'

export function diagnosis(session, render, openPolicy, loadNamespaces) {
  let ns = session.namespace,
    name = '',
    names = [],
    report,
    error,
    listError,
    busy = false,
    version = 0
  let selected = 0,
    ruleName = '',
    fieldName = '',
    sourceView = 'publishedSource',
    live,
    liveError,
    sourceVersion = 0
  let method = 'GET',
    url = '',
    destination = '',
    headers = '',
    advanced = false,
    inputsChanged = false
  const changed = () => {
    if (report?.trace) {
      inputsChanged = true
      document.querySelector('#trace-changed')?.removeAttribute('hidden')
    }
  }

  function choosePolicy(i, rule = '') {
    selected = i
    ruleName = rule
    fieldName = ''
    sourceView = 'publishedSource'
    live = liveError = undefined
    sourceVersion++
  }
  function showSource(i, rule) {
    choosePolicy(i, rule)
    render()
    if (matchMedia('(max-width: 800px)').matches)
      document.getElementById('rule-source').scrollIntoView({ block: 'start' })
  }
  async function list(refresh = false) {
    const ticket = ++version
    report = error = listError = undefined
    names = []
    busy = true
    choosePolicy(0)
    render()
    try {
      if (refresh) await loadNamespaces()
      if (ticket !== version) return
      if (session.namespaces.length && !session.namespaceError && !session.namespaces.includes(ns)) {
        ns = session.namespaces[0]
        name = ''
      }
      const res = await api('sandboxes' + query({ namespace: ns }))
      if (ticket !== version) return
      names = res.data
      if (!names.includes(name)) name = names[0] || ''
    } catch (e) {
      if (ticket === version) listError = e
    }
    if (ticket !== version) return
    busy = false
    if (name) await inspect(false)
    else render()
  }
  async function inspect(simulate) {
    const ticket = ++version
    busy = true
    error = undefined
    inputsChanged = false
    if (simulate) {
      ns = report.namespace
      name = report.name
    }
    if (!simulate) {
      report = undefined
      choosePolicy(0)
    }
    render()
    try {
      let body
      if (simulate) {
        const pairs = headers ? JSON.parse(headers) : {}
        if (
          !pairs ||
          typeof pairs !== 'object' ||
          Array.isArray(pairs) ||
          Object.values(pairs).some((v) => typeof v !== 'string')
        )
          throw new Error(t('headers') + ' · {"name":"value"}')
        body = { inspectionID: report.inspectionID, method, url, destination, headers: pairs }
      }
      const res = await api('diagnosis' + query({ namespace: ns, name }), body)
      if (ticket !== version) return
      if (simulate) report.trace = res.data.trace
      else report = res.data
      const decisive =
        report.trace?.steps.find((s) => ['blocked', 'bypass', 'runtime'].includes(s.outcome)) ||
        report.trace?.steps.find((s) => s.outcome === 'matched')
      choosePolicy(
        decisive?.policy ??
          Math.max(
            0,
            report.policies.findIndex((p) => p.kind.endsWith('SecurityProfile'))
          ),
        decisive?.rule || ''
      )
    } catch (e) {
      if (ticket === version) {
        error = e
        if (simulate && e.status?.code === 410) {
          report.inspectionID = undefined
          error = new Error(t('expiredSnapshot'))
        }
        if (report?.trace) delete report.trace
      }
    } finally {
      if (ticket === version) {
        busy = false
        render()
      }
    }
  }
  function typeFor(p) {
    return session.resources.find((k) => k.kind === p.kind)
  }
  async function readLive() {
    sourceView = 'liveSource'
    live = liveError = undefined
    const ticket = ++sourceVersion,
      p = report.policies[selected]
    render()
    try {
      const type = typeFor(p)
      let result
      if (type)
        result = (
          await api(
            'policies/' + type.resource + '/' + encodeURIComponent(p.name) + query({ namespace: p.namespace || ns })
          )
        ).data
      else if (p.kind === 'Sandbox')
        result = (await api('sandboxes/' + encodeURIComponent(p.name) + query({ namespace: p.namespace }))).data
      else result = (await api('config')).data
      if (ticket === sourceVersion) live = result
    } catch (e) {
      if (ticket === sourceVersion) liveError = e
    }
    if (ticket === sourceVersion) render()
  }

  function sourceCard() {
    const p = report?.policies[selected]
    const head = h('div', { class: 'card-head' }, h('h2', {}, t('source')))
    if (!p) return h('aside', { class: 'card' }, head, h('p', { class: 'empty' }, t('noSource')))
    const isLive = sourceView === 'liveSource',
      type = typeFor(p)
    const publishedRule = p.body?.rules?.find((r) => r.name === ruleName)
    let body = isLive ? (type ? live?.spec : live) : p.body
    let annotationKey
    if (isLive && p.kind === 'Sandbox' && live && ruleName) {
      annotationKey = ['agents.kruise.io/security-profile', 'agents.kruise.io/security-rules'].find((k) =>
        Object.hasOwn(live, k)
      )
      if (annotationKey) {
        try {
          const decoded = parseJSON(live[annotationKey])
          body = Array.isArray(decoded) ? { rules: decoded } : decoded
        } catch {
          body = live[annotationKey]
        } // Show the original invalid annotation.
      }
    }
    const idx = body?.rules?.findIndex((r) => r.name === ruleName) ?? -1
    const target = idx >= 0 ? body.rules[idx] : body
    if (target !== undefined && typeof target !== 'string') head.append(formatPicker(render))
    const rulePath = annotationKey ? annotationKey + ' → rules[' + idx + ']' : 'spec.rules[' + idx + ']'
    const loc =
      isLive && ruleName && live && (type || annotationKey)
        ? idx < 0
          ? t('currentRuleMissing')
          : t('sourceLocation') + ' · ' + rulePath
        : ''
    const ruleCompare =
      isLive && live && type && p.uid && live.uid !== p.uid
        ? t('replaced')
        : isLive && idx >= 0 && publishedRule
          ? t(equal(publishedRule, target) ? 'sameRule' : 'sourceDifference')
          : ''
    const segments = h(
      'div',
      { class: 'segments' },
      ['publishedSource', 'liveSource'].map((k) =>
        btn(
          t(k),
          () => {
            if (k === 'liveSource') void readLive()
            else {
              sourceView = k
              render()
            }
          },
          { 'aria-pressed': String(sourceView === k) }
        )
      )
    )
    const pins = publishedRule
      ? ['match', 'methods', 'paths', 'actions'].filter((k) => pretty(target)?.includes(JSON.stringify(k) + ':'))
      : []
    return h(
      'aside',
      { class: 'card', id: 'rule-source' },
      head,
      h('div', { class: 'card-body' }, segments),
      h('div', { class: 'card-caption' }, [p.kind, p.namespace, p.name, ruleName].filter(Boolean).join(' / ')),
      loc && h('div', { class: 'card-body' }, note(loc), ruleCompare && note(ruleCompare)),
      ...notices(liveError),
      target !== undefined ? code(target, publishedRule ? fieldName : undefined) : note(t(isLive ? 'listing' : 'missingSource')),
      (type || pins.length > 0) &&
        h(
          'div',
          { class: 'card-foot' },
          pins.length > 0 &&
            h(
              'div',
              { class: 'tokens' },
              h('span', { class: 'subtle' }, t('fields')),
              pins.map((k) =>
                btn(
                  labelFor('field', k),
                  () => {
                    fieldName = fieldName === k ? '' : k
                    render()
                  },
                  { 'aria-pressed': String(fieldName === k) }
                )
              )
            ),
          type &&
            btn(t('openPolicy') + ' ↗', () => openPolicy(type.resource, p.namespace || ns, p.name), {
              class: 'compact'
            })
        )
    )
  }
  function summary() {
    const trace = report?.trace
    let title = report?.name || t('initial')
    let prose = report ? t('attachmentCount', { n: report.policies.length }) : t('initialBody')
    if (trace) {
      const decisive = trace.steps.find((s) => s.outcome === trace.outcome)
      const outputs = {
        blocked: ['blockedTitle', 'explainBlocked'],
        bypass: ['bypassTitle', 'explainBypass'],
        runtime: ['runtimeTitle', 'explainRuntime'],
        noProfiles: ['noProfilesTitle', 'explainNoProfiles'],
        destinationAuthorization: ['destinationTitle', 'explainDestination']
      }
      const keys = outputs[trace.outcome]
      title = keys ? t(keys[0]) : labelFor('state', trace.outcome)
      prose = keys ? t(keys[1], { rule: decisive?.rule || '—', status: trace.status }) : t('traceIncomplete')
    }
    return h(
      'div',
      {},
      h(
        'p',
        { class: 'eyebrow' },
        trace ? t('traceResult') : report ? labelFor('state', report.state) : t('diagnosis')
      ),
      h('h1', {}, title),
      h('p', { class: 'lede' }, prose),
      trace && h('div', { class: 'meta' }, t('sandbox'), h('code', {}, report.namespace + '/' + report.name)),
      trace && h('p', { id: 'trace-changed', class: 'note', hidden: !inputsChanged }, t('traceInputsChanged'))
    )
  }
  function traces() {
    if (!report?.trace) return null
    const steps = report.trace.steps
    return h(
      'section',
      { class: 'section' },
      h('div', { class: 'heading-row' }, h('h2', {}, t('trace')), pill(t('stepCount', { n: steps.length }))),
      h(
        'ol',
        { class: 'rows' },
        steps.map((s, i) =>
          h(
            'li',
            {},
            btn(
              [
                h('span', { class: 'index' }, String(i + 1)),
                h(
                  'span',
                  { class: 'row-main' },
                  s.rule || report.policies[s.policy].name,
                  h(
                    'small',
                    {},
                    [
                      report.policies[s.policy].name,
                      s.match != null ? t('matchGroup', { n: s.match }) : '',
                      ...(s.actions || [])
                    ]
                      .filter(Boolean)
                      .join(' · ')
                  )
                ),
                pill(labelFor('state', s.outcome))
              ],
              () => showSource(s.policy, s.rule),
              { class: 'row' + (selected === s.policy && ruleName === s.rule ? ' current' : '') }
            )
          )
        )
      )
    )
  }
  function publication() {
    if (!report) return null
    return h(
      'section',
      { class: 'section stack' },
      h('h2', {}, t('attached')),
      !report.policies.length && note(t('noAttached')),
      h(
        'ul',
        { class: 'rows' },
        report.policies.map((p, i) =>
          h(
            'li',
            {},
            btn(
              [
                h('span', { class: 'index' }, String(i + 1)),
                h(
                  'span',
                  { class: 'row-main' },
                  p.name,
                  h('small', {}, p.kind + (p.namespace ? ' / ' + p.namespace : ''))
                ),
                !p.available && pill(t('state_missingReference')),
                h('span', { class: 'arrow' }, '↗')
              ],
              () => showSource(i),
              { class: 'row' + (selected === i ? ' current' : '') }
            )
          )
        )
      ),
      details(
        t('evidence'),
        h(
          'div',
          { class: 'stack' },
          ...[
            ['replica', report.replica],
            ['snapshot', report.snapshotVersion],
            ['workload', report.workloadUID],
            ['Sandbox UID', report.uid]
          ].map(([k, v]) => h('div', { class: 'meta' }, t(k), h('code', {}, v || '—')))
        )
      ),
      report.failures?.length > 0 &&
        h(
          'div',
          { class: 'notice problem' },
          h('strong', {}, t('failures')),
          h('p', {}, t('retained')),
          report.failures.map((f) => h('p', {}, h('code', {}, f.key), ' · ', f.message))
        )
    )
  }
  function requestForm() {
    const run = () => {
      if (name && url && !busy) void inspect(true)
    }
    const more = details(
      t('advanced'),
      h(
        'div',
        { class: 'stack' },
        field(
          t('destination'),
          input(
            destination,
            (v) => {
              destination = v
              changed()
            },
            { placeholder: '192.0.2.1:443', disabled: busy }
          )
        ),
        field(
          t('headers') + ' · JSON',
          textarea(
            headers,
            (v) => {
              headers = v
              changed()
            },
            { placeholder: '{"content-type":"application/json"}', rows: 2, disabled: busy }
          )
        )
      ),
      advanced
    )
    more.addEventListener('toggle', () => {
      advanced = more.open
    })
    return h(
      'form',
      {
        class: 'section stack',
        onsubmit: (e) => {
          e.preventDefault()
          run()
        }
      },
      h('h2', {}, t('request')),
      h(
        'div',
        { class: 'form-grid' },
        field(
          t('method'),
          input(
            method,
            (v) => {
              method = v
              changed()
            },
            { required: true, disabled: busy }
          )
        ),
        field(
          t('url'),
          input(
            url,
            (v) => {
              url = v
              changed()
            },
            { type: 'url', required: true, disabled: busy, placeholder: 'https://api.example.com/upload' }
          )
        )
      ),
      more,
      h(
        'div',
        { class: 'actions' },
        h('button', { type: 'submit', class: 'primary', disabled: busy || !report.inspectionID }, t('simulate') + ' →')
      ),
      note(t('scope'))
    )
  }
  function page() {
    return h(
      'div', {},
      h('div', { class: 'toolbar' },
        picker('sandbox-namespace', t('namespace'), session.namespaces, ns, (value) => {
          ns = value
          name = ''
          void list()
        }),
        picker('sandbox-name', t('sandbox'), names, name, (value) => {
          name = value
          void inspect(false)
        }),
        btn(t('refresh'), () => void list(true), { disabled: busy })
      ),
      ...notices(session.namespaceError),
      ...notices(listError),
      ...notices(error),
      busy && note(t('listing')),
      !busy && !name && !listError && note(t('noSandbox')),
      h(
        'div',
        { class: 'spread' },
        h('article', { class: 'reading' }, summary(), traces(), report && requestForm(), publication()),
        sourceCard()
      )
    )
  }
  return { page, start: list }
}
