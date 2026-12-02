import { btn, h, t } from './common.js'

const compact = matchMedia('(max-width: 840px)')

function fit(menu) {
  menu.classList.toggle('compact-nav', compact.matches)
  menu.open = !compact.matches
}

export function focusCurrentPage(container) {
  container.querySelector(compact.matches ? 'summary' : '[aria-current="page"]').focus({ preventScroll: true })
}

export function pageNavigation(active, changePage) {
  const menu = h('details', { class: 'page-menu' },
    h('summary', {}, t(active)),
    h('div', { class: 'page-links' }, ['diagnosis', 'policies', 'preview', 'config'].map((key) =>
      btn(t(key), () => changePage(key), { 'aria-current': active === key ? 'page' : null })
    ))
  )
  fit(menu)
  menu.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && compact.matches && menu.open) {
      menu.open = false
      focusCurrentPage(menu)
      event.preventDefault()
    }
  })
  menu.addEventListener('focusout', (event) => {
    if (compact.matches && !menu.contains(event.relatedTarget)) menu.open = false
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
  if (!compact.matches) return
  const menu = document.querySelector('.page-menu[open]')
  if (menu && !menu.contains(target)) menu.open = false
})
