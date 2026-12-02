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

export function diagnosis(session, render, openPolicy, loadNamespaces, syncSelection) {
  let ns = session.namespace,
    name = '',
    names = [],
    report,
    error,
    listError,
    missing,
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
    inputsChanged = false,
    lastRequest = '',
    simulationError,
    invalidURL = false
  const headerRows = []
  const changed = () => {
    if (simulationError && report?.inspectionID) {
      simulationError = undefined
      document.getElementById('simulation-error')?.replaceChildren()
    }
    if (report?.trace && !inputsChanged) {
      inputsChanged = true
      document.getElementById('diagnosis').classList.add('inputs-changed')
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
    document.getElementById('rule-source').focus({ preventScroll: true })
    document.querySelector('#rule-source .card-head').scrollIntoView({ block: 'nearest' })
  }
  async function list(refresh = false) {
    const ticket = ++version
    report = error = listError = missing = undefined
    names = []
    sandboxChoices = undefined
    busy = true
    choosePolicy(0)
    render()
    try {
      if (refresh) await loadNamespaces()
      if (ticket !== version) return
      if (session.namespaces.length && !session.namespaceError && !session.namespaces.includes(ns)) {
        missing = 'missingNamespace'
      } else {
        const res = await api('workloads' + query({ namespace: ns }))
        if (ticket !== version) return
        names = res.data
        if (name && !names.includes(name)) missing = 'missingWorkload'
        else if (!name && !lookupName) name = names[0] || ''
      }
    } catch (e) {
      if (ticket === version) listError = e
    }
    if (ticket !== version) return
    busy = false
    syncSelection()
    if (missing || listError) render()
    else if (name) await inspect()
    else if (lookupName) await locateSandbox(lookupName)
    else render()
  }
  async function inspect(requestHeaders, requestedSandbox) {
    const simulate = requestHeaders !== undefined
    const ticket = ++version
    busy = true
    error = missing = simulationError = undefined
    if (!simulate) {
      inputsChanged = invalidURL = false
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
      if (simulate) {
        report.trace = res.data.trace
        lastRequest = body.method + ' ' + body.url
        inputsChanged = false
      } else {
        report = res.data
        const bindings = report.sandboxes || []
        const preferred = requestedSandbox ?? sandboxUID
        if (preferred && !bindings.some((b) => b.uid === preferred))
          error = new Error(t('bindingChanged'))
        sandboxUID = bindings.some((b) => b.uid === preferred)
          ? preferred
          : preferred == null && bindings.length === 1
            ? bindings[0].uid
            : ''
        syncSelection()
      }
      const decisive =
        report.trace?.steps.find((s) => ['blocked', 'bypass', 'runtime'].includes(s.outcome)) ||
        report.trace?.steps.find((s) => s.outcome === 'matched')
      choosePolicy(decisive?.policy ?? scopeSourceIndex(), decisive?.rule || '')
    } catch (e) {
      if (ticket === version) {
        if (simulate) {
          simulationError = e
          if (e.status?.code === 410) {
            report.inspectionID = undefined
            simulationError = new Error(t('expiredSnapshot'))
          }
        } else error = e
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
      return h('aside', { class: 'card', id: 'rule-source', tabindex: '-1' }, head, h('p', { class: 'empty' }, t('noSource')))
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
      { class: 'card', id: 'rule-source', tabindex: '-1' },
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
    const policy = decisive && report.policies[decisive.policy]
    return h(
      'div',
      { class: 'trace-result', 'aria-live': 'polite' },
      h('div', { class: 'result-label' },
        h('strong', { class: 'fresh-only' }, t('traceResult')),
        h('strong', { class: 'stale-only' }, t('previousResult')),
        h('code', {}, lastRequest)
      ),
      h('div', { class: 'fresh-only' },
        h('h3', {}, title),
        h('p', {}, prose),
        decisive?.rule && h('div', { class: 'meta' }, t('hitSource'),
          h('code', {}, [policy.kind, policy.name, decisive.rule].join(' / ')))
      ),
      h('div', { class: 'stale-only' },
        h('p', {}, [trace.status ? 'HTTP ' + trace.status : labelFor('state', trace.outcome), decisive?.rule].filter(Boolean).join(' · ')),
        note(t('traceInputsChanged'))
      )
    )
  }
  function traces() {
    if (!report?.trace) return null
    const steps = report.trace.steps
    return h(
      'section',
      { class: 'section trace-path fresh-only' },
      h('div', { class: 'heading-row' }, h('h2', {}, t('trace')), h('span', { class: 'count' }, t('stepCount', { n: steps.length }))),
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
                h('span', { class: s.outcome === report.trace.outcome ? 'pill decisive' : 'pill' }, labelFor('state', s.outcome))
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
  function pickScope(uid, push = true) {
    const focused = document.activeElement.closest('.scope-tabs')
    ++version
    busy = false
    expandedRules.clear()
    sandboxUID = uid
    delete report.trace
    error = simulationError = undefined
    inputsChanged = invalidURL = false
    choosePolicy(scopeSourceIndex())
    syncSelection(push)
    render()
    if (focused) document.querySelector('.scope-tabs [aria-pressed=true]')?.focus({ preventScroll: true })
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
    const urlHint = h('span', { id: 'url-error', class: 'field-error', role: 'alert', hidden: !invalidURL }, t('httpUrl'))
    const urlField = input(url, (value) => {
      url = value
      invalidURL = false
      urlHint.hidden = true
      urlField.removeAttribute('aria-invalid')
      changed()
    }, {
      type: 'url', required: true, disabled: busy, placeholder: 'https://api.example.com/upload',
      pattern: '[Hh][Tt][Tt][Pp][Ss]?://.+',
      'aria-invalid': invalidURL ? 'true' : null, 'aria-describedby': 'url-error',
      oninvalid: () => {
        invalidURL = true
        urlHint.hidden = false
        urlField.setAttribute('aria-invalid', 'true')
      }
    })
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
        class: 'section stack', id: 'request-form', tabindex: '-1',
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
        h('label', { class: 'field' }, h('span', {}, t('url')), urlField, urlHint)
      ),
      more,
      h('div', { id: 'simulation-error' }, ...notices(simulationError)),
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
          h('span', { class: 'fresh-only' }, t('simulate')),
          h('span', { class: 'stale-only' }, t('simulateAgain')),
          ' →'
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
  async function locateSandbox(value, push = false) {
    const ticket = ++version
    expandedRules.clear()
    lookupName = value
    evidenceOpen = false
    name = ''
    busy = true
    error = missing = simulationError = report = undefined
    inputsChanged = invalidURL = false
    sandboxUID = null
    choosePolicy(0)
    syncSelection(push)
    render()
    try {
      const res = await api('diagnosis' + query({ namespace: ns, name: value }))
      if (ticket !== version) return
      if (res.data.workloadName && res.data.workloadNamespace === ns && names.includes(res.data.workloadName)) {
        name = res.data.workloadName
        lookupName = ''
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
      { id: 'diagnosis', class: inputsChanged ? 'inputs-changed' : '' },
      h(
        'div',
        { class: 'toolbar' },
        picker('sandbox-namespace', t('namespace'), session.namespaces, ns, (value) => {
          ns = value
          sandboxUID = null
          lookupName = name = ''
          syncSelection(true)
          void list()
        }),
        picker('workload-name', t('workloadName'), names, name, (value) => {
          name = value
          lookupName = ''
          sandboxUID = null
          syncSelection(true)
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
          ? picker('find-sandbox', t('sandbox'), sandboxChoices, lookupName, (value) => void locateSandbox(value, true))
          : note(t('noSandbox'))),
      ...notices(session.namespaceError),
      ...notices(listError),
      ...notices(error),
      busy && note(t('listing')),
      missing && h('p', { class: 'notice problem', role: 'alert' },
        t(missing, { name: missing === 'missingNamespace' ? ns : name })),
      !busy && !missing && !name && !lookupName && !report && !listError && note(t('noWorkloads')),
      h(
        'div',
        { class: 'object-heading' },
        h('h1', {}, report?.name || name || lookupName || t('initial')),
        report
          ? h('div', { class: 'object-meta' },
              h('span', {}, [report.target === 'workload' ? 'Pod' : 'Sandbox', ns].join(' · ')),
              h('span', { class: 'publication-state' + (report.state === 'published' ? ' published' : '') }, labelFor('state', report.state)))
          : !missing && !busy && note(t('initialBody'))
      ),
      report && h('nav', { class: 'section-jumps', 'aria-label': t('onThisPage') },
        h('a', { href: '#policy-scope' }, t('jumpPolicies')),
        h('a', { href: '#request-form' }, t('jumpRequest')),
        h('a', { href: '#rule-source' }, t('jumpSource'))
      ),
      h(
        'div',
        { class: 'spread' },
        h('article', { class: 'reading', id: 'policy-scope', tabindex: '-1' }, publication(), bindingsPanel()),
        report &&
          h('div', { class: 'reading diagnostic-detail' }, requestForm(), summary(), traces(), sourceCard())
      )
    )
  }
  return {
    page,
    selection() {
      const params = { namespace: ns }
      if (name) {
        params.workload = name
        if (sandboxUID != null) params.scope = sandboxUID || 'workload'
      } else if (lookupName) params.sandbox = lookupName
      return params
    },
    restore(params) {
      const scope = params.get('scope')
      const namespace = params.get('namespace') || session.namespace
      const workload = params.get('workload') || ''
      if (report?.target === 'workload' && namespace === ns && workload === name &&
          (scope === 'workload' || report.sandboxes?.some((binding) => binding.uid === scope))) {
        pickScope(scope === 'workload' ? '' : scope, false)
        return
      }
      ns = namespace
      name = workload
      lookupName = name ? '' : params.get('sandbox') || ''
      sandboxUID = scope === 'workload' ? '' : scope
      return list()
    }
  }
}
