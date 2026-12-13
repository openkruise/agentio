import { api, btn, details, equal, field, h, input, labelFor, note, notices, pill, query, select, t } from './common.js'
import { ruleSource } from './source.js'
import { importRequest } from './request.js'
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
    selectedStep,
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
    lastRun,
    previousRun,
    simulationError,
    invalidURL = false
  const headerRows = []
  const changed = () => {
    document.getElementById('request-options')?.replaceChildren(requestOptions())
    if (simulationError && report?.inspectionID) {
      simulationError = undefined
      document.getElementById('simulation-error')?.replaceChildren()
    }
    if (report?.trace && !inputsChanged) {
      inputsChanged = true
      document.getElementById('diagnosis').classList.add('inputs-changed')
    }
  }

  function choosePolicy(i, step) {
    selected = i
    selectedStep = step
    fieldName = ''
    sourceView = 'publishedSource'
    live = liveError = undefined
    sourceVersion++
  }
  function showSource(i, step) {
    choosePolicy(i, step)
    render()
    const card = document.getElementById('rule-source')
    card.focus({ preventScroll: true })
    card.scrollIntoView({ block: 'start' })
  }
  async function list(refresh = false) {
    const ticket = ++version
    report = error = listError = missing = undefined
    previousRun = lastRun = undefined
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
      previousRun = lastRun = undefined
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
        previousRun = lastRun
        lastRun = { body, trace: report.trace }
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
      choosePolicy(decisive?.policy ?? scopeSourceIndex(), decisive)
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
      else if (p.kind === 'Sandbox') {
        const params = query({ namespace: p.namespace, decode: !!selectedStep?.rule })
        result = (await api('sandboxes/' + encodeURIComponent(p.name) + params)).data
      } else result = (await api('config')).data
      if (ticket === sourceVersion) live = result
    } catch (e) {
      if (ticket === sourceVersion) liveError = e
    }
    if (ticket === sourceVersion) render()
  }

  function sourceCard() {
    const p = report.policies[selected]
    const sandbox = sandboxSourceIndex()
    const type = p && typeFor(p)
    return ruleSource({
      policy: p, step: selectedStep, view: sourceView, live, error: liveError, snapshot: report.snapshotVersion,
      field: fieldName, render,
      onView(key) {
        fieldName = ''
        sourceView = key
        if (key !== 'publishedSource' && (!live || key === 'liveSource')) void readLive()
        else render()
      },
      onField(key) {
        fieldName = fieldName === key ? '' : key
        render()
        const mark = document.querySelector('#rule-source .mark')
        if (mark) mark.scrollIntoView({ block: 'center' })
      },
      sandboxButton: sandbox >= 0 && (selected !== sandbox || selectedStep) &&
        btn(t('viewSandboxSource'), () => showSource(sandbox), { class: 'compact' }),
      open: type && (() => openPolicy(type.resource, p.namespace || ns, p.name))
    })
  }
  function requestOptions() {
    const n = headerRows.filter(row => row.name.trim() || row.value).length
    const options = n ? [t('headerCount', { n })] : []
    if (destination) options.push(t('destinationOverride', { destination }))
    return options.length ? ' · ' + options.join(' · ') : ''
  }
  function describe(run, showRequest) {
    const { body, trace } = run
    const sandbox = report.sandboxes?.find(b => b.uid === body.sandboxUID)
    const scope = sandbox ? scopeLabel(sandbox) : report.target ? t('workloadOnly') : report.name
    const result = trace.status ? 'HTTP ' + trace.status : labelFor('state', trace.outcome)
    const headers = Object.keys(body.headers).join(', ')
    return h('div', { class: 'outcome-' + trace.outcome }, h('strong', {}, scope + ' · ' + result),
      showRequest && h('code', {}, [body.method + ' ' + body.url, headers, body.destination].filter(Boolean).join(' · ')))
  }
  function comparison() {
    if (!previousRun || equal(previousRun.body, lastRun.body)) return
    const a = previousRun.trace.steps, b = lastRun.trace.steps
    let index = 0
    while (index < a.length && equal(a[index], b[index])) index++
    const step = a[index] || b[index]
    const label = step?.tcp ? t('tcpCheck') : step?.rule
    const changedHeaders = !equal(previousRun.body.headers, lastRun.body.headers)
    const changedRequest = ['method', 'url', 'destination'].some(key => previousRun.body[key] !== lastRun.body[key])
    return h('div', { class: 'compare-runs fresh-only' },
      h('h3', {}, t('runComparison')),
      h('div', { class: 'run-pair' }, describe(previousRun, changedRequest || changedHeaders),
        describe(lastRun, changedRequest || changedHeaders)),
      changedHeaders && note(t('changedHeaders')),
      step ? note(t('firstChange', { n: index + 1, rule: label || report.policies[step.policy].name })) :
        note(t('samePath')))
  }
  function summary() {
    const trace = report?.trace
    if (!trace) return null
    const decisive = trace.steps.find(s => s.outcome === trace.outcome)
    const policy = decisive && report.policies[decisive.policy]
    const titles = {
      blocked: 'state_blocked', bypass: 'state_bypass', runtime: 'runtimeTitle',
      noProfiles: 'noProfilesTitle', destinationAuthorization: 'destinationTitle'
    }
    const title = titles[trace.outcome] ? t(titles[trace.outcome]) : labelFor('state', trace.outcome)
    const rule = decisive?.tcp ? t('tcpCheck') : decisive?.rule
    const alternatives = sandboxUID ? [{ uid: '', name: t('workloadOnly') }] : report.sandboxes || []
    let comparisonUID = alternatives[0]?.uid
    const { body } = lastRun
    return h('section', { class: 'card simulation-result' },
      h('div', { class: 'trace-result outcome-' + trace.outcome, 'aria-live': 'polite' },
        h('div', { class: 'fresh-only' },
          h('h3', {}, title, trace.status && ' · HTTP ' + trace.status,
            rule && btn(rule + ' ↓', () => showSource(decisive.policy, decisive), { class: 'rule-link' })),
          policy && h('div', { class: 'meta' }, [policy.kind, policy.name].join(' / ')),
          decisive?.tcp && note(t('tcpHint')),
          trace.outcome === 'runtime' && !decisive?.tcp && note(t('explainRuntime')),
          trace.outcome === 'bypass' && note(t('explainBypass', { rule })),
          trace.outcome === 'noProfiles' && note(t('explainNoProfiles')),
          !titles[trace.outcome] && note(t('traceIncomplete'))),
        h('div', { class: 'stale-only' },
          h('strong', {}, t('previousResult') + ' · ' + (trace.status ? 'HTTP ' + trace.status : title)),
          note(t('traceInputsChanged'))),
        h('code', { class: 'request-summary' }, [body.method + ' ' + body.url,
          Object.keys(body.headers).join(', '), body.destination].filter(Boolean).join(' · ')),
        alternatives.length > 0 && h('div', { class: 'actions fresh-only compare-scope' },
          btn(t('compareScope', { name: alternatives.length === 1 ? scopeLabel(alternatives[0]) : 'Sandbox' }), () => {
            pickScope(comparisonUID)
            void inspect(body.headers)
          }, { class: 'compact', disabled: busy }),
          alternatives.length > 1 && select(alternatives.map(b => [b.uid, scopeLabel(b)]),
            comparisonUID, uid => { comparisonUID = uid }, { 'aria-label': t('scopeSelect') }))),
      comparison(),
      traces()
    )
  }
  function traces() {
    if (!report?.trace) return null
    const steps = report.trace.steps
    return h(
      'section',
      { class: 'trace-path fresh-only' },
      h('div', { class: 'card-head' }, h('h2', {}, t('trace')), h('span', { class: 'count' }, t('stepCount', { n: steps.length }))),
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
                  s.tcp ? t('tcpCheck') : s.rule || report.policies[s.policy].name,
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
              () => showSource(s.policy, s),
              { class: 'row' + (selectedStep === s ? ' current' : '') }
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
    if (uid === sandboxUID) return
    const focused = document.activeElement.closest('.scope-tabs')
    ++version
    busy = false
    expandedRules.clear()
    sandboxUID = uid
    delete report.trace
    error = undefined
    if (report.inspectionID) simulationError = undefined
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
    const profiles = report.policies.flatMap((policy, index) =>
      policy.kind === 'Sandbox' && (!report.target || policy.sandboxUID === sandboxUID) ? [{ policy, index }] : []
    )
    return h(
      'section',
      { class: 'card sandbox-inspection' },
      h('div', { class: 'card-head' },
        h('h2', {}, bindings.length ? t('relatedSandboxes') : 'Sandbox · ' + report.name),
        bindings.length > 0 && selector),
      (!report.target || binding) && inlineRulesPanel(profiles, report.trace, expandedRules, render)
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
        h('span', { class: 'arrow', 'aria-hidden': 'true' }, '›')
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
        'dl',
        { class: 'publication-fields' },
        [
          ['replica', report.replica],
          ['snapshot', report.snapshotVersion],
          ['workload', report.workloadUID],
          ...(report.uid ? [['Sandbox UID', report.uid]] : [])
        ].map(([k, v]) => [h('dt', {}, t(k)), h('dd', {}, h('code', {}, v || '—'))])
      ),
      evidenceOpen
    )
    evidence.addEventListener('toggle', () => {
      if (evidence.isConnected) evidenceOpen = evidence.open
    })
    return h(
      'section',
      { class: 'card workload-policies' },
      h('div', { class: 'card-head' }, h('h2', {}, t('attached')),
        h('span', { class: 'count' }, t('itemCount', { n: entries.length }))),
      entries.length
        ? h(
            'ul',
            { class: 'rows' },
            entries.map(([p, i]) => h('li', {}, policyRow(p, i)))
          )
        : h('p', { class: 'card-body note' }, t('noAttached')),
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
      [t('advanced'), h('span', { id: 'request-options' }, requestOptions())],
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
        headerEditor(),
        btn(t('clearOptions'), () => {
          destination = ''
          headerRows.length = 0
          changed()
          render()
        }, { class: 'compact', disabled: busy })
      ),
      advanced
    )
    more.addEventListener('toggle', () => {
      if (more.isConnected) advanced = more.open
    })
    return h(
      'form',
      {
        class: 'card', id: 'request-form', tabindex: '-1',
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
      h('div', { class: 'card-head' }, h('h2', {}, t('request')),
        btn(t('importCurl'), () => importRequest(request => {
          method = request.method
          url = request.url
          destination = ''
          headerRows.splice(0, headerRows.length, ...request.headers)
          advanced = headerRows.length > 0
          invalidURL = false
          changed()
          render()
          document.querySelector('#request-form input[type=url]').focus()
        }), { class: 'compact', disabled: busy })),
      h('div', { class: 'card-body stack' },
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
        h('div', { id: 'simulation-error' }, ...notices(simulationError),
          !report.inspectionID && btn(t('refreshSnapshot'), refresh, { disabled: busy }))
      ),
      h(
        'div',
        { class: 'card-foot' },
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
        ),
        note(t('scope'))
      )
    )
  }
  function refresh() {
    return report && !report.target && lookupName ? locateSandbox(lookupName) : list(true)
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
    previousRun = lastRun = undefined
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
      h('div', { class: 'policy-header' },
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
            refresh,
            { disabled: busy }
          ),
          btn(t('findSandbox'), () => void searchSandboxes(), { disabled: busy }),
          sandboxChoices &&
            (sandboxChoices.length
              ? picker('find-sandbox', t('sandbox'), sandboxChoices, lookupName, (value) => void locateSandbox(value, true))
              : note(t('noSandbox')))
        )
      ),
      ...notices(session.namespaceError),
      ...notices(listError),
      ...notices(error),
      busy && note(t('listing')),
      missing && h('p', { class: 'notice problem', role: 'alert' },
        t(missing, { name: missing === 'missingNamespace' ? ns : name })),
      !busy && !missing && !name && !lookupName && !report && !listError && note(t('noWorkloads')),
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
          h('div', { class: 'reading diagnostic-detail' }, requestForm(), summary(), sourceCard())
      )
    )
  }
  return {
    page,
    fillRequest(verb, address) {
      method = verb
      url = address
      destination = ''
      headerRows.length = 0
      advanced = invalidURL = false
    },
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
        const next = scope === 'workload' ? '' : scope
        if (next === sandboxUID) render()
        else pickScope(next, false)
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
