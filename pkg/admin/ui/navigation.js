import { h, t } from './common.js'

const resourcePages = ['workloads', 'sandboxes', 'policies']
export const pages = [...resourcePages, 'diagnosis', 'analyze', 'preview', 'config']
const compact = matchMedia('(max-width: 1230px)')
const useMenu = () => compact.matches

function fit(menu) {
  menu.classList.toggle('compact-nav', useMenu())
  menu.open = !useMenu()
  menu.querySelector('.resource-menu').open = useMenu()
}

export function focusCurrentPage(container) {
  const current = container.querySelector('[aria-current="page"]')
  const trigger = useMenu() ? container.querySelector('summary') : current.closest('.resource-menu')?.querySelector('summary')
  const target = trigger || current
  target.focus({ preventScroll: true })
}

export function pageNavigation(active, hrefFor, changePage) {
  const link = key => h('a', {
    href: hrefFor(key), 'aria-current': active === key ? 'page' : null,
    onclick: (event) => {
      if (event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
      event.preventDefault()
      changePage(key)
    }
  }, t(key))
  const group = h('details', { class: 'resource-menu' },
    h('summary', {}, t('resourceManagement')), h('div', {}, resourcePages.map(link)))
  const menu = h('details', { class: 'page-menu' },
    h('summary', {}, t(active)),
    h('div', { class: 'page-links' }, link('metrics'), group,
      pages.filter(key => key !== 'metrics' && !resourcePages.includes(key)).map(link)))
  fit(menu)
  menu.addEventListener('keydown', (event) => {
    const popup = useMenu() ? menu : group
    if (event.key === 'Escape' && popup.open) {
      popup.open = false
      popup.querySelector('summary').focus()
      event.preventDefault()
    }
  })
  menu.addEventListener('focusout', (event) => {
    const popup = useMenu() ? menu : group
    if (!popup.contains(event.relatedTarget)) popup.open = false
  })
  return h('nav', { class: 'page-nav', 'aria-label': t('workbench') }, menu)
}

compact.addEventListener('change', () => {
  const menu = document.querySelector('.page-menu')
  if (!menu) return
  const focused = menu.contains(document.activeElement)
  fit(menu)
  if (focused) focusCurrentPage(menu)
})

document.addEventListener('pointerdown', ({ target }) => {
  const menu = document.querySelector(useMenu() ? '.page-menu[open]' : '.resource-menu[open]')
  if (menu && !menu.contains(target)) menu.open = false
})
