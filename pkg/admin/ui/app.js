import { api, btn, code, formatPicker, h, locale, locales, note, notices, select, setLocale, t } from './common.js'
import { diagnosis } from './diagnosis.js'
import { policyPreview } from './preview.js'
import { policyBrowser } from './policies.js'
import { loginPage } from './login.js'
import { pageNavigation, focusCurrentPage } from './navigation.js'

const root = document.querySelector('#app')
const header = h('header')
const main = h('main')
root.replaceChildren(header, main)
const signingIn = location.pathname === '/login'
let session,
  error,
  logoutError,
  active = new URLSearchParams(location.search).get('page') === 'preview' ? 'preview' : 'diagnosis',
  preview,
  diag,
  policies,
  config,
  configError,
  configLoading = false
const visited = new Set()
function changePage(key) {
  active = key
  renderHeader()
  const first = !visited.has(key)
  visited.add(key)
  if (first && key === 'policies') void policies.start()
  if (first && key === 'diagnosis') void diag.start()
  if (first && key === 'config') void loadConfig()
  render()
}
async function loadConfig() {
  configLoading = true
  configError = undefined
  render()
  try {
    config = (await api('config')).data
  } catch (e) {
    configError = e
  } finally {
    configLoading = false
    render()
  }
}
function configPage() {
  return h(
    'div',
    { class: 'spread' },
    h(
      'article',
      { class: 'reading' },
      h(
        'div',
        {},
        h('p', { class: 'eyebrow' }, t('readOnly')),
        h('h1', {}, t('config')),
        h('p', { class: 'lede' }, t('configIntro'))
      ),
      h(
        'div',
        { class: 'actions' },
        btn(t('refresh'), () => void loadConfig(), { disabled: configLoading })
      ),
      ...notices(configError),
      config?.failures?.map((f) =>
        h('div', { class: 'notice problem' }, h('code', {}, f.key), h('p', {}, f.message))
      )
    ),
    h(
      'aside',
      { class: 'card' },
      h('div', { class: 'card-head' }, h('h2', {}, t('configObject')), config?.items?.length > 0 && formatPicker(render)),
      configLoading && note(t('listing')),
      config?.items?.map((item) =>
        h(
          'section',
          {},
          h(
            'div',
            { class: 'card-caption' },
            [item.metadata.namespace, item.metadata.name].filter(Boolean).join('/')
          ),
          code(item.spec)
        )
      ),
      config && !config.items?.length && h('div', { class: 'empty' }, t('noConfig'))
    )
  )
}
function renderHeader() {
  const focusedNav = header.querySelector('.page-nav')?.contains(document.activeElement)
  document.documentElement.lang = locale
  document.title = 'Agentio · ' + t('workbench')
  header.replaceChildren(
    h(
      'div',
      { class: 'bar' },
      h('span', { class: 'brand' }, h('span', { class: 'sign', 'aria-hidden': 'true' }), 'Agentio'),
      diag ? pageNavigation(active, changePage) : h('span', { class: 'brand-sub' }, t('workbench')),
      h(
        'div',
        { class: 'bar-right' },
        session && h('span', { class: 'context', title: t('context') + ' · ' + session.context }, session.context),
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
  const focusedPicker = root.querySelector('.picker input:focus')?.id
  const content = signingIn ? loginPage(render) : !session
    ? error
      ? notices(error)
      : note(t('listing'))
    : !diag ? note(t('listing')) : active === 'diagnosis'
      ? diag.page()
      : active === 'policies'
        ? policies.page()
        : active === 'preview' ? preview.page() : configPage()
  main.replaceChildren(...[...notices(logoutError), content].flat())
  if (focusedPicker) document.getElementById(focusedPicker)?.focus({ preventScroll: true })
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
    preview = policyPreview(session, render, () => changePage('policies'))
    policies = policyBrowser(session, render, loadNamespaces, (kind, object) => {
      preview.copy(kind, object)
      changePage('preview')
    })
    diag = diagnosis(session, render, (kind, ns, name) => {
      active = 'policies'
      renderHeader()
      visited.add('policies')
      policies.fromSource(kind, ns, name)
    }, loadNamespaces)
    visited.add(active)
    renderHeader()
    if (active === 'diagnosis') await diag.start()
    else render()
  } catch (e) {
    error = e
    render()
  }
}
renderHeader()
if (signingIn) render()
else void start()
