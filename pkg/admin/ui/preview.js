import { api, btn, h, note, notices, select, syntax, t, toYAML } from './common.js'

export function policyPreview(session, browse, changePage) {
  const example = {
    apiVersion: 'agents.kruise.io/v1alpha1',
    kind: 'SecurityProfile',
    metadata: { name: 'preview-example', namespace: session.namespace },
    spec: {
      selector: { matchLabels: { tier: 'backend' } },
      rules: [
        {
          name: 'allow-export',
          match: [{ domains: ['api.example.com'], methods: ['GET'] }],
          actions: { bypass: true }
        }
      ]
    }
  }
  let original = toYAML(example), draft = original, report, error, busy = false, version = 0
  const pageSize = 30
  let offset = 0, change = '', namespace = '', search = ''

  function reset() {
    version++
    busy = false
    report = error = undefined
    offset = 0
    change = namespace = search = ''
  }

  function updateResult() {
    const result = document.getElementById('preview-result')
    if (!result) return // The request can finish on another page.
    result.replaceChildren(...results())
    document.getElementById('analyze-draft').disabled = busy || !draft.trim()
    paintDraft()
  }

  async function analyze() {
    reset()
    const ticket = version
    busy = true
    updateResult()
    try {
      const response = await api('preview', { yaml: draft })
      if (ticket === version) report = response.data
    } catch (e) {
      if (ticket === version) error = e
    } finally {
      if (ticket === version) {
        busy = false
        updateResult()
      }
    }
  }

  const gutter = h('div', { class: 'line-numbers', 'aria-hidden': 'true' })
  const colors = h('pre', { class: 'draft-colors', 'aria-hidden': 'true' })
  const editor = h('textarea', {
    id: 'draft-yaml', class: 'draft-editor', wrap: 'off', spellcheck: 'false', autocomplete: 'off',
    onscroll: () => {
      gutter.scrollTop = colors.scrollTop = editor.scrollTop
      colors.scrollLeft = editor.scrollLeft
    },
    oninput: () => {
      draft = editor.value
      reset()
      updateResult()
    }
  })

  function paintDraft() {
    const lines = draft.split('\n')
    const invalid = new Set(report?.issues.map(issue => issue.line))
    gutter.replaceChildren(...lines.map((_, i) =>
      h('div', { class: invalid.has(i + 1) ? 'line-error' : '' }, i + 1)))
    colors.replaceChildren(...lines.map((line, i) =>
      h('div', { class: invalid.has(i + 1) ? 'line-error' : '' }, syntax(line || ' '))))
  }

  function jump(line) {
    const lines = editor.value.split('\n')
    const start = lines.slice(0, line - 1).reduce((sum, s) => sum + s.length + 1, 0)
    editor.focus()
    editor.setSelectionRange(start, start + (lines[line - 1]?.length || 0))
    editor.scrollLeft = 0
    editor.scrollTop = Math.max(0, (line - 3) * parseFloat(getComputedStyle(editor).lineHeight))
  }

  function coveragePanel(c) {
    const counts = new Map()
    for (const pod of c.pods) counts.set(pod.namespace, (counts.get(pod.namespace) || 0) + 1)
    const scope = global => global ? t('configAllNamespaces') : c.namespace
    const scopeChanged = c.existing && c.beforeGlobal !== c.afterGlobal
    const selector = text => text === '<none>' ? t('allLabels') : text
    const list = h('div', { class: 'coverage-list' })
    const filters = h('div', { class: 'tokens' })
    const rows = c.pods.filter(p => p.change !== 'retained').concat(c.pods.filter(p => p.change === 'retained'))
    function draw(next = 0) {
      offset = next
      for (const button of filters.children) button.setAttribute('aria-pressed', String(button.value === change))
      const term = search.trim().toLowerCase()
      const visible = rows.filter(p => (!change || change === p.change) &&
        (!namespace || namespace === p.namespace) && (p.namespace + '/' + p.name).includes(term))
      if (!visible.length) {
        list.replaceChildren(note(t('noMatchingPods')))
        return
      }
      const table = h('table', { class: 'coverage-table' },
        h('thead', {}, h('tr', {}, ['Pod', t('podLabels'), t('coverageChange')].map(v => h('th', { scope: 'col' }, v)))),
        h('tbody', {}, visible.slice(offset, offset + pageSize).map(p => {
          const target = { namespace: p.namespace, workload: p.name }
          return h('tr', {},
            h('td', {}, h('a', {
              href: '/?' + new URLSearchParams({ page: 'diagnosis', ...target }),
              onclick: event => {
                if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
                event.preventDefault()
                changePage('diagnosis', target)
              }
            }, p.name), h('small', {}, p.namespace)),
            h('td', {}, Object.entries(p.labels || {}).map(([key, value]) => h('code', {}, key + '=' + value))),
            h('td', {}, h('span', { class: 'pill delta-' + p.change }, t(c.existing ? 'delta_' + p.change : 'previewMatch'))))
        })))
      list.replaceChildren(table)
      if (visible.length > pageSize) list.append(h('div', { class: 'actions' },
        btn('←', () => draw(offset - pageSize), { disabled: !offset, 'aria-label': t('prevPods') }),
        h('span', {}, offset + 1 + '–' + Math.min(offset + pageSize, visible.length) + ' / ' + visible.length),
        btn('→', () => draw(offset + pageSize), { disabled: offset + pageSize >= visible.length, 'aria-label': t('nextPods') })))
    }
    if (c.existing) for (const key of ['', 'added', 'removed', 'retained']) {
      filters.append(btn(key ? t('delta_' + key) + ' ' + c[key] : t('all') + ' ' + rows.length,
        () => { change = key; draw() }, { value: key, class: key && 'delta-' + key }))
    }
    draw(offset)
    return h('section', { class: 'card' },
      h('div', { class: 'card-head' }, h('h2', {}, t('estimatedCoverage'))),
      h('div', { class: 'card-body stack' },
        h('div', { class: scopeChanged ? 'notice scope-change' : 'scope-estimate' },
          h('strong', {}, scopeChanged ? scope(c.beforeGlobal) + ' → ' : '', scope(c.afterGlobal)),
          h('p', {}, c.existing ? t('podComparison', { old: c.removed + c.retained, next: c.added + c.retained })
            : t('newCoverage', { n: c.added })),
          h('code', { class: 'note' }, c.existing && selector(c.before) + ' → ', selector(c.after))),
        c.existing && filters,
        rows.length > 0 && h('div', { class: 'list-tools' },
          h('input', { type: 'search', value: search, placeholder: t('searchPods'), 'aria-label': t('searchPods'),
            oninput: e => { search = e.target.value; draw() } }),
          counts.size > 1 && select([['', t('namespaceCount', { n: counts.size })],
            ...Array.from(counts, ([ns, n]) => [ns, ns + ' · ' + n])], namespace, v => { namespace = v; draw() },
            { 'aria-label': t('namespace') })),
        list),
      h('div', { class: 'card-foot' }, note(t('coverageNote'))))
  }
  function results() {
    const head = h('div', { class: 'card-head' }, h('h2', {}, t('draftValidation')))
    const validation = h('section', { class: 'card' }, head)
    if (!report) {
      if (error) validation.append(...notices(error))
      else validation.append(h('p', { class: 'card-body note' }, t(busy ? 'analyzingDraft' : 'previewPrompt')))
      return [validation]
    }
    const invalid = report.issues.length > 0
    head.append(h('span', { class: 'pill ' + (invalid ? 'delta-removed' : 'delta-added') }, t(invalid ? 'invalid' : 'passed')))
    validation.append(invalid
      ? h('ul', { class: 'rows' }, report.issues.map(e =>
          h('li', {}, btn([
            h('span', { class: 'row-main' }, e.path, h('small', {}, e.message)),
            h('code', {}, 'L' + e.line)
          ], () => jump(e.line), { class: 'row' }))))
      : h('p', { class: 'card-body note' }, t('staticChecks')))
    if (report.coverage) return [validation, coveragePanel(report.coverage)]
    validation.append(h('div', { class: 'card-foot' }, note(t('noCoverage'))))
    return [validation]
  }
  function page() {
    editor.setAttribute('aria-label', t('draftYaml'))
    if (editor.value !== draft) editor.value = draft
    paintDraft()
    return h(
      'article',
      { class: 'reading' },
      h('div', {}, h('h1', {}, t('preview')), note(t('previewIntro'))),
      h(
        'div',
        { class: 'spread' },
        h(
          'section',
          { class: 'card' },
          h(
            'div',
            { class: 'card-head' },
            h('h2', {}, t('draftYaml')),
            btn(t('copyExisting'), browse, { class: 'compact' })
          ),
          h('div', { class: 'draft-surface' }, gutter, h('div', { class: 'draft-text' }, colors, editor)),
          h(
            'div',
            { class: 'card-foot' },
            btn(t('analyzeDraft'), analyze, {
              class: 'primary',
              id: 'analyze-draft',
              disabled: busy || !draft.trim()
            })
          )
        ),
        h('aside', { id: 'preview-result', class: 'reading', 'aria-live': 'polite' }, results())
      )
    )
  }
  return {
    page,
    copy(kind, obj) {
      if (draft !== original && !window.confirm(t('replaceDraft'))) return false
      reset()
      original = toYAML({
        apiVersion: example.apiVersion,
        kind,
        metadata: { name: obj.name, ...(obj.namespace && { namespace: obj.namespace }) },
        spec: obj.spec
      })
      draft = original
      return true
    }
  }
}
