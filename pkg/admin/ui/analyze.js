import { api, btn, h, input, labelFor, locale, note, notices, query, select, t } from './common.js'
import { picker } from './picker.js'

export function analysisSummary(checks) {
  const sum = key => checks.reduce((n, check) => n + check[key], 0)
  const findings = checks.flatMap(check => (check.findings || []).map(f => ({ ...f, kind: check.kind })))
  findings.sort((a, b) => a.severity.localeCompare(b.severity))
  return {
    count: sum('count') - (checks.find(c => c.kind === 'Runtime')?.count || 0),
    errors: sum('errors'), warnings: sum('warnings'),
    incomplete: checks.filter(c => c.unavailable).length, findings
  }
}

function coverage({ checks, systemNamespace }) {
  return h('aside', { class: 'card analysis-coverage' },
    h('div', { class: 'card-head' }, h('h2', {}, t('checkCoverage')), note(t('scannedCount'))),
    checks.map(c => {
      const problems = c.errors + c.warnings
      const status = c.unavailable ? 'incompleteCheck' : c.skipped ? 'checkSkipped'
        : problems ? 'issueCount' : c.count ? 'passed' : 'noObjects'
      const color = c.unavailable || c.errors ? 'obs-fail' : c.warnings ? 'analysis-warn' : c.count ? 'obs-ok' : 'subtle'
      return h('div', { class: 'card-body' },
        h('div', { class: 'analysis-row' },
          h('code', {}, labelFor('check', c.kind)), h('span', { class: color }, t(status, { n: problems })),
          h('b', {}, c.skipped ? '—' : c.count.toLocaleString(locale))),
        c.skipped && note(t(c.skipped)), c.notes?.map(key => note(t(key))),
        c.unavailable && h('p', { class: 'obs-fail' }, c.unavailable))
    }),
    h('div', { class: 'card-foot' }, note(t('checkScope', { ns: systemNamespace }))))
}

export function systemAnalysis(session, render, changePage, sync) {
  let namespace = session.namespace, version = 0, report, error, severity = '', search = ''
  async function run(push = false) {
    const current = ++version
    report = error = undefined
    sync(push)
    render()
    try {
      const { data } = await api('analyze' + query({ namespace }))
      if (current === version) report = data
    } catch (e) {
      if (current === version) error = e
    }
    if (current === version) render()
  }

  function finding({ kind, name, code, evidence, severity }) {
    const type = session.resources.find(r => r.kind === kind)
    const ns = ['Pod', 'Runtime'].includes(kind) ? report.systemNamespace : type?.namespaced ? namespace : ''
    return h('article', { class: 'card-body analysis-finding ' + severity },
      h('div', { class: 'analysis-label' },
        h('span', { class: 'pill' }, t('label_' + severity)), h('h3', {}, t('finding_' + code)),
        h('code', {}, code)),
      h('div', { class: 'analysis-target' },
        h('code', {}, [labelFor('check', kind), ns, name].filter(Boolean).join(' / ')),
        type && btn(t('openPolicy') + ' →', () => changePage('policies', {
          resource: type.resource, ...(type.namespaced && { namespace }), name
        }), { class: 'compact' }),
        ['Service', 'AgentioConfig'].includes(kind) &&
          btn(t('openConfig') + ' →', () => changePage('config'), { class: 'compact' }),
        ['Pod', 'Runtime'].includes(kind) &&
          btn(t('metrics') + ' →', () => changePage('metrics'), { class: 'compact' })),
      h('code', { class: 'obs-path' }, evidence),
      h('p', {}, h('strong', {}, t('nextCheck')), ' · ', t('hint_' + code)))
  }

  function results() {
    const { count, errors, warnings, incomplete, findings } = analysisSummary(report.checks)
    const list = h('div', { class: 'analysis-list' })
    const draw = () => {
      const needle = search.trim().toLowerCase()
      const matches = findings.filter(f => (!severity || f.severity === severity) &&
        [f.kind, f.code, f.name, f.evidence, t('finding_' + f.code)].join(' ').toLowerCase().includes(needle))
      const empty = findings.length ? 'noFindingsMatch' : incomplete ? 'incompleteResult' : 'checksPassed'
      list.replaceChildren(...(matches.length ? matches.map(finding) : [h('p', { class: 'empty' }, t(empty))]))
    }
    draw()
    const stat = (key, num, tone) => h('div', {}, t(key),
      h('div', { class: 'obs-number ' + (num && tone || '') }, num.toLocaleString(locale)))
    return [
      h('div', { class: 'card obs-stats' }, stat('checkedObjects', count), stat('severity_error', errors, 'obs-fail'),
        stat('severity_warning', warnings, 'analysis-warn'), stat('incompleteCheck', incomplete, 'obs-fail')),
      incomplete > 0 && h('div', { class: 'notice problem', role: 'alert' }, t('incompleteNotice', {
        kinds: report.checks.filter(c => c.unavailable).map(c => labelFor('check', c.kind)).join(', ')
      })),
      h('div', { class: 'obs-columns analysis-columns' },
        h('section', { class: 'card' },
          h('div', { class: 'card-head' }, h('h2', {}, t('findings')),
            note(t('analysisTime', { time: new Date(report.at).toLocaleString(locale), ms: report.tookMs }))),
          findings.length > 0 && h('div', { class: 'card-body obs-filters' },
            select([['', t('all')], ['error', t('severity_error')], ['warning', t('severity_warning')]],
              severity, value => { severity = value; draw() }, { 'aria-label': t('severity') }),
            input(search, value => { search = value; draw() },
              { type: 'search', placeholder: t('filterFindings'), 'aria-label': t('filterFindings') })),
          findings.length < errors + warnings && h('div', { class: 'card-foot' },
            note(t('sampleFindings', { shown: findings.length, total: errors + warnings }))),
          list),
        coverage(report))
    ]
  }

  function page() {
    const busy = !report && !error
    return h('div', { class: 'obs-page analysis' },
      h('div', { class: 'obs-title' },
        h('div', {}, h('h1', {}, t('analyze')), note(t('analysisScope'))),
        h('div', { class: 'obs-filters' },
          picker('analysis-namespace', t('namespace'), session.namespaces, namespace, value => {
            namespace = value
            search = severity = ''
            void run(true)
          }),
          btn(t(busy ? 'analyzing' : error ? 'retry' : 'runAnalysis'), () => run(),
            { class: 'primary', disabled: busy }))),
      notices(session.namespaceError), notices(error),
      busy && h('p', { class: 'note', role: 'status' }, t('analysisBusy')),
      report && results())
  }

  return {
    page,
    selection: () => ({ namespace }),
    restore(params) {
      namespace = params.get('namespace') || session.namespace
      search = severity = ''
      return run()
    }
  }
}
