import { api, btn, h, locale, locales, note, notices, select, setLocale, t } from './common.js'
import { configuration } from './config.js'
import { systemAnalysis } from './analyze.js'
import { diagnosis } from './diagnosis.js'
import { policyPreview } from './preview.js'
import { policyBrowser } from './policies.js'
import { loginPage } from './login.js'
import { overview } from './overview.js'
import { requestLogs } from './logs.js'
import { resourceBrowser } from './resources.js'
import { pages, pageNavigation, focusCurrentPage } from './navigation.js'

const root = document.querySelector('#app')
const header = h('header')
const main = h('main')
root.replaceChildren(header, main)
const signingIn = location.pathname === '/login'
let session,
  error,
  logoutError,
  active = 'diagnosis',
  preview,
  diag,
  analyze,
  policies,
  metrics,
  logs,
  config
const visited = new Set()
const resources = {}
function view(key) {
  if (Object.hasOwn(resources, key)) return resources[key]
  if (key === 'analyze') return analyze
  if (key === 'diagnosis') return diag
  if (key === 'policies') return policies
}
function pageURL(key, selection = view(key)?.selection()) {
  return '/?' + new URLSearchParams({ page: key, ...selection })
}
function syncSelection(key, push) {
  if (key !== active) return
  const next = pageURL(key)
  if (next !== location.pathname + location.search) {
    if (push) history.pushState(null, '', next)
    else history.replaceState(null, '', next + location.hash)
  }
  header.querySelector('[aria-current=page]')?.setAttribute('href', next)
}
function changePage(key, selection) {
  const next = pageURL(key, selection)
  if (next !== location.pathname + location.search) history.pushState(null, '', next)
  openLocation(selection !== undefined)
  window.scrollTo(0, 0)
}
function openLocation(explicit = false) {
  const params = new URLSearchParams(location.search)
  const key = params.get('page')
  active = pages.includes(key) ? key : 'diagnosis'
  const first = !visited.has(active)
  visited.add(active)
  renderHeader()
  metrics?.activate(active === 'metrics')
  if (active === 'logs' && !logs.loaded()) void logs.load()
  if (view(active) && (explicit || first || pageURL(active) !== location.pathname + location.search))
    void view(active).restore(params)
  else if (first && active === 'config') void config.load()
  else render()
}
window.addEventListener('popstate', () => {
  if (diag && pageURL(active) !== location.pathname + location.search) openLocation()
})
function renderPage(key) {
  if (key === active) render()
}
function renderHeader() {
  const focusedNav = header.querySelector('.page-nav')?.contains(document.activeElement)
  document.documentElement.lang = locale
  document.title = 'Agentio · ' + t(diag ? active : 'workbench')
  header.replaceChildren(
    h(
      'div',
      { class: 'bar' },
      h('span', { class: 'brand' }, h('span', { class: 'sign', 'aria-hidden': 'true' }), 'Agentio'),
      diag ? pageNavigation(active, pageURL, changePage) : h('span', { class: 'brand-sub' }, t('workbench')),
      h(
        'div',
        { class: 'bar-right' },
        session && h('span', { class: 'context', title: session.context }, t('context') + ' · ', h('code', {}, session.context)),
        session?.user && btn(t('signOut'), async () => {
          try {
            await api('logout', {})
            location.replace('/login')
          } catch (e) {
            logoutError = e
            render()
          }
        }),
        select(
          Object.entries(locales).map(([k, v]) => [k, v.name]),
          locale,
          (k) => {
            setLocale(k)
            renderHeader()
            header.querySelector('.lang').focus()
            render()
          },
          { class: 'lang', 'aria-label': t('language') }
        )
      )
    )
  )
  if (focusedNav) focusCurrentPage(header)
}
function render() {
  const search = main.querySelector('#resource-search:focus')
  const focusedPicker = root.querySelector('.picker input:focus')?.id
  const focusedMetric = main.querySelector('.overview :focus')?.id
  const current = { metrics, logs, analyze, diagnosis: diag, policies, preview, config, ...resources }[active]
  const content = signingIn ? loginPage(render) : !session
    ? error
      ? notices(error)
      : note(t('listing'))
    : !diag ? note(t('listing')) : current.page()
  main.replaceChildren(...[...notices(logoutError), content].flat())
  if (search) {
    const next = main.querySelector('#resource-search')
    next?.focus({ preventScroll: true })
    next?.setSelectionRange(search.selectionStart, search.selectionEnd)
  }
  if (focusedPicker) document.getElementById(focusedPicker)?.focus({ preventScroll: true })
  if (focusedMetric) document.getElementById(focusedMetric)?.focus({ preventScroll: true })
}
async function loadNamespaces() {
  try {
    session.namespaces = (await api('namespaces')).data
    session.namespaceError = undefined
  } catch (e) {
    session.namespaceError = e
  }
}
async function start() {
  render()
  try {
    session = (await api('session')).data
    session.namespaces = [session.namespace]
    await loadNamespaces()
    if (session.namespaces.length && !session.namespaces.includes(session.namespace)) {
      session.namespace = session.namespaces[0]
    }
    config = configuration(() => renderPage('config'))
    analyze = systemAnalysis(session, () => renderPage('analyze'), changePage, push => syncSelection('analyze', push))
    preview = policyPreview(session, () => changePage('policies'), changePage)
    policies = policyBrowser(session, () => renderPage('policies'), loadNamespaces, (kind, object) => {
      if (preview.copy(kind, object)) changePage('preview')
    }, (push) => syncSelection('policies', push))
    diag = diagnosis(session, () => renderPage('diagnosis'), (kind, ns, name) => {
      changePage('policies', { resource: kind, namespace: ns, name })
    }, loadNamespaces, (push) => syncSelection('diagnosis', push))
    if (session.logs) {
      pages.unshift('logs')
      logs = requestLogs(session, () => renderPage('logs'), (row) => {
        const [namespace, workload] = row.workload.split('/')
        diag.fillRequest(row.method, row.scheme + '://' + row.host + row.path)
        changePage('diagnosis', { namespace, workload })
      })
    }
    pages.unshift('metrics')
    const openLogs = (workload, sample) => {
      logs.filter('', undefined, workload, sample)
      changePage('logs')
    }
    for (const kind of ['workloads', 'sandboxes']) {
      resources[kind] = resourceBrowser(kind, session, () => renderPage(kind), changePage,
        (push) => syncSelection(kind, push), openLogs)
    }
    metrics = overview(session, () => renderPage('metrics'), (code, point) => {
      logs.filter(code, point)
      changePage('logs')
    }, () => changePage('analyze'))
    openLocation()
  } catch (e) {
    error = e
    render()
  }
}
renderHeader()
if (signingIn) render()
else void start()
