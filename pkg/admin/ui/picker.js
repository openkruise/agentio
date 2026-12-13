import { h, t } from './common.js'

// The text filters the list. Only choosing an option changes the selected resource.
export function picker(id, label, choices, value, onChoose) {
  const options = choices.map((choice) => typeof choice === 'string' ? [choice, choice] : choice)
  const selected = options.find(([key]) => key === value)?.[1] ?? value
  const box = h('input', {
    id, role: 'combobox', type: 'text', autocomplete: 'off', spellcheck: 'false',
    'aria-autocomplete': 'list', 'aria-expanded': 'false', 'aria-controls': id + '-options',
    placeholder: t('searchOrSelect')
  })
  const menu = h('ul', { id: id + '-options', class: 'picker-menu', role: 'listbox', 'aria-label': label, hidden: true })
  const toggle = h('button', { type: 'button', class: 'picker-toggle', tabindex: '-1',
    'aria-label': t('pickerOptions', { name: label }), 'aria-haspopup': 'listbox',
    'aria-controls': menu.id, 'aria-expanded': 'false' })
  toggle.addEventListener('mousedown', (event) => event.preventDefault())
  toggle.addEventListener('click', () => {
    const wasOpen = !menu.hidden
    box.focus()
    if (wasOpen) close()
    else { show(''); box.select() }
  })
  box.value = selected
  let shown = [], active = -1

  function close() {
    menu.hidden = true
    box.value = selected
    box.setAttribute('aria-expanded', 'false')
    toggle.setAttribute('aria-expanded', 'false')
    box.removeAttribute('aria-activedescendant')
  }
  function activate(index, scroll = false) {
    menu.children[active]?.classList.remove('active')
    active = index
    const row = shown[index] && menu.children[index]
    if (row) {
      row.classList.add('active')
      box.setAttribute('aria-activedescendant', row.id)
      if (scroll) row.scrollIntoView({ block: 'nearest' })
    } else box.removeAttribute('aria-activedescendant')
  }
  function show(term) {
    const search = term.trim().toLowerCase()
    shown = options.filter(([, text]) => text.toLowerCase().includes(search))
    menu.replaceChildren(...shown.map(([key, text], index) =>
      h('li', { id: id + '-opt-' + index, role: 'option', 'aria-selected': String(key === value),
        onclick: () => choose(index) }, text)))
    if (!shown.length) menu.append(h('li', { class: 'picker-empty', role: 'presentation' }, t('noChoices')))
    menu.hidden = false
    box.setAttribute('aria-expanded', 'true')
    toggle.setAttribute('aria-expanded', 'true')
    activate(shown.length ? Math.max(0, shown.findIndex(([key]) => key === value)) : -1)
  }
  function choose(index) {
    const [key] = shown[index]
    close()
    if (key !== value) {
      onChoose(key)
    }
  }
  box.addEventListener('focus', () => box.select())
  box.addEventListener('click', () => {
    if (menu.hidden) { show(''); box.select() }
  })
  box.addEventListener('input', () => show(box.value))
  box.addEventListener('blur', close)
  menu.addEventListener('mousedown', (event) => event.preventDefault())
  box.addEventListener('keydown', (event) => {
    if (event.isComposing) return
    if (event.key === 'Escape') { close(); return }
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault()
      if (menu.hidden) show('')
      else if (shown.length) activate(Math.max(0, Math.min(shown.length - 1, active + (event.key === 'ArrowDown' ? 1 : -1))), true)
    } else if (event.key === 'Enter') {
      event.preventDefault()
      if (menu.hidden) show('')
      else if (active !== -1) choose(active)
    }
  })
  return h('div', { class: 'field picker' }, h('label', { for: id }, label),
    h('div', { class: 'picker-box' }, box, toggle), menu)
}
