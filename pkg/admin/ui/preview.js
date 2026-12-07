import { api, btn, h, note, notices, t } from './common.js'
import { stringify } from './vendor/yaml-stringify.js'

export function policyPreview(session, render, browse) {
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
  let original = stringify(example),
    draft = original,
    report,
    error,
    busy = false,
    version = 0,
    offset = 0
  const pageSize = 30

  function reset() {
    version++
    busy = false
    report = error = undefined
    offset = 0
  }
  async function analyze() {
    const ticket = ++version
    busy = true
    report = error = undefined
    offset = 0
    render()
    try {
      const response = await api('preview', { yaml: draft })
      if (ticket === version) report = response.data
    } catch (e) {
      if (ticket === version) error = e
    } finally {
      if (ticket === version) {
        busy = false
        render()
      }
    }
  }
  function jump(line) {
    const editor = document.getElementById('draft-yaml')
    const lines = editor.value.split('\n')
    const start = lines.slice(0, line - 1).reduce((sum, s) => sum + s.length + 1, 0)
    editor.focus()
    editor.setSelectionRange(start, start + (lines[line - 1]?.length || 0))
    editor.scrollTop = Math.max(0, (line - 3) * parseFloat(getComputedStyle(editor).lineHeight))
  }
  function coveragePanel(c) {
    const counts = ['added', 'removed', 'retained']
    const nav = (delta) => {
      offset += delta
      render()
    }
    return h(
      'section',
      { class: 'section stack' },
      h('h2', {}, t('estimatedCoverage')),
      c.existing
        ? h(
            'div',
            {},
            h(
              'p',
              { class: 'lede' },
              t('podComparison', { old: c.removed + c.retained, next: c.added + c.retained })
            ),
            h('code', { class: 'note' }, c.before + ' → ' + c.after)
          )
        : h('p', { class: 'lede' }, t('newCoverage', { n: c.added })),
      c.existing &&
        h(
          'div',
          { class: 'tokens' },
          counts.map((k) => h('span', { class: 'pill delta-' + k }, t('delta_' + k) + ' ' + c[k]))
        ),
      c.pods.length
        ? h(
            'table',
            { class: 'coverage-table' },
            h(
              'thead',
              {},
              h(
                'tr',
                {},
                ['Pod', t('podLabels'), t('coverageChange')].map((v) => h('th', { scope: 'col' }, v))
              )
            ),
            h(
              'tbody',
              {},
              c.pods.slice(offset, offset + pageSize).map((p) =>
                h(
                  'tr',
                  {},
                  h('td', {}, h('strong', {}, p.name), h('small', {}, p.namespace)),
                  h(
                    'td',
                    {},
                    Object.entries(p.labels || {}).map(([key, value]) => h('code', {}, key + '=' + value))
                  ),
                  h(
                    'td',
                    {},
                    h(
                      'span',
                      { class: 'pill delta-' + p.change },
                      t(c.existing ? 'delta_' + p.change : 'previewMatch')
                    )
                  )
                )
              )
            )
          )
        : note(t('noMatchingPods')),
      c.pods.length > pageSize &&
        h(
          'div',
          { class: 'actions' },
          btn('←', () => nav(-pageSize), { disabled: offset === 0, 'aria-label': t('prevPods') }),
          h('span', {}, offset + 1 + '–' + Math.min(offset + pageSize, c.pods.length) + ' / ' + c.pods.length),
          btn('→', () => nav(pageSize), {
            disabled: offset + pageSize >= c.pods.length,
            'aria-label': t('nextPods')
          })
        ),
      note(t('coverageNote'))
    )
  }
  function results() {
    if (error) return notices(error)
    if (!report) return [note(t(busy ? 'analyzingDraft' : 'previewPrompt'))]
    return [
      h(
        'div',
        { class: 'heading-row' },
        h('h2', {}, t('draftValidation')),
        h(
          'span',
          { class: 'pill ' + (report.issues.length ? 'delta-removed' : 'delta-added') },
          t(report.issues.length ? 'invalid' : 'passed')
        )
      ),
      report.issues.length
        ? h(
            'ul',
            { class: 'rows' },
            report.issues.map((e) =>
              h(
                'li',
                {},
                btn(
                  [
                    h('span', { class: 'row-main' }, e.path, h('small', {}, e.message)),
                    h('code', {}, 'L' + e.line)
                  ],
                  () => jump(e.line),
                  { class: 'row' }
                )
              )
            )
          )
        : note(t('staticChecks')),
      report.coverage ? coveragePanel(report.coverage) : note(t('noCoverage'))
    ]
  }
  function page() {
    const editor = h('textarea', {
      id: 'draft-yaml',
      class: 'draft-editor',
      'aria-label': t('draftYaml'),
      spellcheck: 'false',
      autocomplete: 'off',
      oninput: (event) => {
        draft = event.target.value
        reset()
        document.getElementById('preview-result').replaceChildren(...results())
        document.getElementById('analyze-draft').disabled = !draft.trim()
      }
    })
    editor.value = draft
    return h(
      'article',
      { class: 'reading' },
      h('div', {}, h('h1', {}, t('preview')), note(t('previewIntro'))),
      h(
        'div',
        { class: 'spread preview-spread' },
        h(
          'section',
          { class: 'card' },
          h(
            'div',
            { class: 'card-head' },
            h('h2', {}, t('draftYaml')),
            btn(t('copyExisting'), browse, { class: 'compact' })
          ),
          editor,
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
        h(
          'aside',
          { class: 'card' },
          h('div', { id: 'preview-result', class: 'card-body stack', 'aria-live': 'polite' }, results())
        )
      )
    )
  }
  return {
    page,
    copy(kind, obj) {
      if (draft !== original && !window.confirm(t('replaceDraft'))) return false
      reset()
      original = stringify({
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
