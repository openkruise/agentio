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
  t
} from './common.js'
import { inlineRulesPanel } from './inline-rules.js'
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
  let evidenceOpen = false
  const expandedRules = new Set()
  let sandboxUID = null,
    sandboxChoices,
    lookupName = ''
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
    advanced = false,
    inputsChanged = false
  const headerRows = []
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
    sandboxChoices = undefined
    lookupName = ''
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
      const res = await api('workloads' + query({ namespace: ns }))
      if (ticket !== version) return
      names = res.data
      if (!names.includes(name)) {
        name = names[0] || ''
        sandboxUID = null
      }
    } catch (e) {
      if (ticket === version) listError = e
    }
    if (ticket !== version) return
    busy = false
    if (name) await inspect()
    else render()
  }
  async function inspect(requestHeaders, requestedSandbox) {
    const simulate = requestHeaders !== undefined
    const ticket = ++version
    busy = true
    error = undefined
    inputsChanged = false
    if (!simulate) {
      evidenceOpen = false
      expandedRules.clear()
      report = undefined
      choosePolicy(0)
    }
    render()
    try {
      let body
      if (simulate) {
        body = {
          inspectionID: report.inspectionID,
          sandboxUID: sandboxUID || undefined,
          method,
          url,
          destination,
          headers: requestHeaders
        }
      }
      const res = await api(
        'diagnosis' +
          query({
            namespace: ns,
            name: simulate ? report.name : name,
            target: simulate && !report?.target ? '' : 'workload'
          }),
        body
      )
      if (ticket !== version) return
      if (simulate) report.trace = res.data.trace
      else {
        report = res.data
        const bindings = report.sandboxes || []
        if (requestedSandbox && !bindings.some((b) => b.uid === requestedSandbox))
          error = new Error(t('bindingChanged'))
        const preferred = requestedSandbox ?? sandboxUID
        sandboxUID = bindings.some((b) => b.uid === preferred)
          ? preferred
          : preferred == null && bindings.length === 1
            ? bindings[0].uid
            : ''
      }
      const decisive =
        report.trace?.steps.find((s) => ['blocked', 'bypass', 'runtime'].includes(s.outcome)) ||
        report.trace?.steps.find((s) => s.outcome === 'matched')
      if (simulate && decisive?.rule && report.policies[decisive.policy].kind === 'Sandbox') {
        const position = report.policies[decisive.policy].body.rules.findIndex((r) => r.name === decisive.rule)
        if (position >= 0) expandedRules.add(decisive.policy + '-' + position)
      }
      choosePolicy(decisive?.policy ?? scopeSourceIndex(), decisive?.rule || '')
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
            'policies/' +
              type.resource +
              '/' +
              encodeURIComponent(p.name) +
              query({ namespace: p.namespace || ns })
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
    const sandboxIndex = report ? sandboxSourceIndex() : -1
    const head = h('div', { class: 'card-head' }, h('h2', {}, t('source')))
    if (!p)
      return h('aside', { class: 'card', id: 'rule-source' }, head, h('p', { class: 'empty' }, t('noSource')))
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
      h(
        'div',
        { class: 'card-body actions' },
        segments,
        sandboxIndex >= 0 &&
          (selected !== sandboxIndex || ruleName) &&
          btn(
            t('viewSandboxSource'),
            () => {
              if (selected === sandboxIndex) {
                ruleName = fieldName = ''
                render()
              } else showSource(sandboxIndex)
            },
            { class: 'compact' }
          )
      ),
      h('div', { class: 'card-caption' }, [p.kind, p.namespace, p.name, ruleName].filter(Boolean).join(' / ')),
      loc && h('div', { class: 'card-body' }, note(loc), ruleCompare && note(ruleCompare)),
      ...notices(liveError),
      target !== undefined
        ? code(target, publishedRule ? fieldName : undefined)
        : note(t(isLive ? 'listing' : 'missingSource')),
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
    if (!trace) return null
    const decisive = trace.steps.find((s) => s.outcome === trace.outcome)
    const outputs = {
      blocked: ['blockedTitle', 'explainBlocked'],
      bypass: ['bypassTitle', 'explainBypass'],
      runtime: ['runtimeTitle', 'explainRuntime'],
      noProfiles: ['noProfilesTitle', 'explainNoProfiles'],
      destinationAuthorization: ['destinationTitle', 'explainDestination']
    }
    const keys = outputs[trace.outcome]
    const title = keys ? t(keys[0]) : labelFor('state', trace.outcome)
    const prose = keys ? t(keys[1], { rule: decisive?.rule || '—', status: trace.status }) : t('traceIncomplete')
    return h(
      'div',
      { class: 'notice trace-result', 'aria-live': 'polite' },
      h('p', { class: 'eyebrow' }, t('traceResult')),
      h('h3', {}, title),
      h('p', { class: 'lede' }, prose),
      trace.steps
        .filter((step) => step.outcome === trace.outcome && step.rule)
        .slice(0, 1)
        .map((step) => {
          const policy = report.policies[step.policy]
          return h(
            'div',
            { class: 'meta' },
            t('hitSource'),
            h('code', {}, [policy.kind, policy.name, step.rule].join(' / '))
          )
        }),
      h('p', { id: 'trace-changed', class: 'note', hidden: !inputsChanged }, t('traceInputsChanged'))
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
  function sandboxSourceIndex() {
    return report.policies.findIndex(
      (p) => p.kind === 'Sandbox' && (!report.target || (sandboxUID && p.sandboxUID === sandboxUID))
    )
  }
  function scopeSourceIndex() {
    const sandbox = sandboxSourceIndex()
    if (sandbox >= 0) return sandbox
    const shared = report.policies.findIndex((p) => p.kind.endsWith('SecurityProfile'))
    return shared >= 0 ? shared : report.policies.findIndex((p) => p.kind !== 'Sandbox')
  }
  function pickScope(uid) {
    ++version
    busy = false
    expandedRules.clear()
    sandboxUID = uid
    delete report.trace
    error = undefined
    choosePolicy(scopeSourceIndex())
    render()
  }
  function scopeLabel(binding) {
    return binding.namespace && binding.namespace !== ns ? binding.namespace + '/' + binding.name : binding.name
  }
  function bindingsPanel() {
    const bindings = report?.sandboxes || []
    if (!report || (!bindings.length && report.target)) return null
    const choices = [['', t('workloadOnly')], ...bindings.map((b) => [b.uid, scopeLabel(b)])]
    const selector =
      choices.length <= 4
        ? h(
            'div',
            { class: 'segments scope-tabs', role: 'group', 'aria-label': t('scopeSelect') },
            choices.map(([id, label]) =>
              btn(label, () => pickScope(id), { 'aria-pressed': String(id === sandboxUID) })
            )
          )
        : picker('scope-picker', t('scopeSelect'), choices, sandboxUID, pickScope)
    const binding = bindings.find((b) => b.uid === sandboxUID)
    const activeName = report.target ? binding && scopeLabel(binding) : report.name
    const profiles = report.policies.flatMap((policy, index) =>
      policy.kind === 'Sandbox' && (!report.target || policy.sandboxUID === sandboxUID) ? [{ policy, index }] : []
    )
    return h(
      'section',
      { class: 'section stack sandbox-inspection' },
      bindings.length > 0 && h('div', { class: 'heading-row' }, h('h2', {}, t('relatedSandboxes')), selector),
      activeName && inlineRulesPanel(activeName, profiles, report.trace, expandedRules, render)
    )
  }

  function policyRow(p, i) {
    return btn(
      [
        h(
          'span',
          { class: 'row-main' },
          p.name,
          h('small', {}, [p.kind, p.namespace].filter(Boolean).join(' / '))
        ),
        !p.available && pill(t('state_missingReference')),
        h('span', { class: 'arrow' }, '↗')
      ],
      () => showSource(i),
      { class: 'row' + (selected === i ? ' current' : '') }
    )
  }
  function publication() {
    if (!report) return null
    const entries = report.policies.flatMap((p, i) => (p.kind !== 'Sandbox' ? [[p, i]] : []))
    const evidence = details(
      t('evidence'),
      h(
        'div',
        { class: 'stack' },
        ...[
          ['replica', report.replica],
          ['snapshot', report.snapshotVersion],
          ['workload', report.workloadUID],
          ...(report.uid ? [['Sandbox UID', report.uid]] : [])
        ].map(([k, v]) => h('div', { class: 'meta' }, t(k), h('code', {}, v || '—')))
      ),
      evidenceOpen
    )
    evidence.addEventListener('toggle', () => {
      if (evidence.isConnected) evidenceOpen = evidence.open
    })
    return h(
      'section',
      { class: 'section stack' },
      h('h2', {}, t('attached')),
      entries.length
        ? h(
            'ul',
            { class: 'rows' },
            entries.map(([p, i]) => h('li', {}, policyRow(p, i)))
          )
        : note(t('noAttached')),
      evidence,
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
  function headerEditor() {
    const grid = h('div', { class: 'header-rows' })
    const add = btn(
      '+ ' + t('addHeader'),
      () => {
        headerRows.push({ name: '', value: '' })
        drawRows()
        grid.querySelectorAll('input[name="header-name"]')[headerRows.length - 1].focus()
      },
      { disabled: busy }
    )
    function drawRows() {
      grid.replaceChildren()
      if (!headerRows.length) return
      grid.append(
        h('span', { class: 'subtle' }, t('headerName')),
        h('span', { class: 'subtle' }, t('headerValue')),
        h('span')
      )
      headerRows.forEach((row, index) => {
        const controls = ['name', 'value'].map((key) =>
          input(
            row[key],
            (value) => {
              row[key] = value
              changed()
            },
            {
              name: 'header-' + key,
              disabled: busy,
              spellcheck: 'false',
              autocomplete: 'off',
              'aria-label': t(key === 'name' ? 'headerName' : 'headerValue') + ' ' + (index + 1),
              placeholder: key === 'name' ? 'content-type' : 'application/json'
            }
          )
        )
        const removeLabel = t('removeHeader', { n: index + 1 })
        grid.append(
          ...controls,
          btn(
            h('img', { src: '/trash.svg', alt: '', width: 16, height: 16 }),
            () => {
              headerRows.splice(index, 1)
              changed()
              drawRows()
              const next =
                grid.querySelectorAll('input[name="header-name"]')[Math.min(index, headerRows.length - 1)] || add
              next.focus()
            },
            { class: 'header-remove', 'aria-label': removeLabel, title: removeLabel, disabled: busy }
          )
        )
      })
    }
    drawRows()
    return h('fieldset', { class: 'header-editor' }, h('legend', {}, t('headers')), grid, add)
  }

  function requestForm() {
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
        headerEditor()
      ),
      advanced
    )
    more.addEventListener('toggle', () => {
      if (more.isConnected) advanced = more.open
    })
    return h(
      'form',
      {
        class: 'section stack',
        onsubmit: (e) => {
          e.preventDefault()
          if (!report?.inspectionID || !url || busy) return
          const headers = Object.create(null)
          for (const [index, row] of headerRows.entries()) {
            const name = row.name.trim().toLowerCase()
            if (!name && !row.value) continue
            if (!name || Object.hasOwn(headers, name)) {
              more.open = true
              const input = more.querySelectorAll('input[name="header-name"]')[index]
              input.setCustomValidity(t(name ? 'duplicateHeader' : 'missingHeader'))
              input.reportValidity()
              input.setCustomValidity('')
              return
            }
            headers[name] = row.value
          }
          void inspect(headers)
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
        h(
          'span',
          { class: 'scope-label' },
          t('scopeSelect'),
          h(
            'code',
            {},
            [report.name, ...(report.sandboxes || []).filter((b) => b.uid === sandboxUID).map(scopeLabel)].join(
              ' / '
            )
          )
        ),
        h(
          'button',
          {
            type: 'submit',
            class: 'primary',
            disabled: busy || !report.inspectionID || report.state !== 'published'
          },
          t('simulate') + ' →'
        )
      ),
      note(t('scope'))
    )
  }
  async function searchSandboxes() {
    if (sandboxChoices) {
      sandboxChoices = undefined
      render()
      return
    }
    const ticket = ++version
    busy = true
    error = undefined
    try {
      const res = await api('sandboxes' + query({ namespace: ns }))
      if (ticket === version) sandboxChoices = res.data
    } catch (e) {
      if (ticket === version) error = e.status?.code === 404 ? new Error(t('noSandbox')) : e
    } finally {
      if (ticket === version) {
        busy = false
        render()
      }
    }
  }
  async function locateSandbox(value) {
    const ticket = ++version
    expandedRules.clear()
    lookupName = value
    evidenceOpen = false
    name = ''
    busy = true
    error = report = undefined
    choosePolicy(0)
    render()
    try {
      const res = await api('diagnosis' + query({ namespace: ns, name: value }))
      if (ticket !== version) return
      if (res.data.workloadName && res.data.workloadNamespace === ns && names.includes(res.data.workloadName)) {
        name = res.data.workloadName
        await inspect(undefined, res.data.uid)
      } else {
        name = ''
        sandboxUID = null
        report = res.data
        choosePolicy(scopeSourceIndex())
      }
    } catch (e) {
      if (ticket === version) error = e
    } finally {
      if (ticket === version) {
        busy = false
        render()
      }
    }
  }
  function page() {
    return h(
      'div',
      {},
      h(
        'div',
        { class: 'toolbar' },
        picker('sandbox-namespace', t('namespace'), session.namespaces, ns, (value) => {
          ns = value
          sandboxUID = null
          name = ''
          void list()
        }),
        picker('workload-name', t('workloadName'), names, name, (value) => {
          name = value
          lookupName = ''
          sandboxUID = null
          void inspect()
        }),
        btn(
          t('refresh'),
          () => void (report && !report.target && lookupName ? locateSandbox(lookupName) : list(true)),
          { disabled: busy }
        ),
        btn(t('findSandbox'), () => void searchSandboxes(), { disabled: busy })
      ),
      sandboxChoices &&
        (sandboxChoices.length
          ? picker('find-sandbox', t('sandbox'), sandboxChoices, lookupName, locateSandbox)
          : note(t('noSandbox'))),
      ...notices(session.namespaceError),
      ...notices(listError),
      ...notices(error),
      busy && note(t('listing')),
      !busy && !name && !report && !listError && note(t('noWorkloads')),
      h(
        'div',
        {},
        h('h1', {}, report?.name || name || t('initial')),
        h(
          'p',
          { class: 'meta' },
          report
            ? [report.target === 'workload' ? 'Pod' : 'Sandbox', ns, labelFor('state', report.state)].join(' · ')
            : t('initialBody')
        )
      ),
      h(
        'div',
        { class: 'spread' },
        h('article', { class: 'reading' }, publication(), bindingsPanel()),
        report &&
          h('div', { class: 'reading diagnostic-detail' }, requestForm(), summary(), sourceCard(), traces())
      )
    )
  }
  return { page, start: list }
}
