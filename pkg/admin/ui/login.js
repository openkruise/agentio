import { field, h, t } from './common.js'

let errorKey = ''
let pending = false

let renewal

// Keep drafts in this tab's memory, including while multiple reads await sign-in.
export function renewSession() {
  if (renewal) return renewal
  renewal = new Promise(resolve => {
    const dialog = h('dialog', { class: 'reauth', 'aria-label': t('adminSignIn') })
    const done = () => {
      dialog.close()
      dialog.remove()
      renewal = undefined
      resolve()
    }
    const draw = () => {
      dialog.replaceChildren(loginPage(draw, done))
      dialog.querySelector('[name=password]').focus()
    }
    dialog.addEventListener('cancel', event => event.preventDefault())
    document.body.append(dialog)
    dialog.showModal()
    draw()
  })
  return renewal
}

export function loginPage(render, onSuccess) {
  const previous = document.querySelector('.login-form')
  const username = h('input', {
    name: 'username', autocomplete: 'username', required: true,
    value: previous?.elements.username.value ?? 'admin'
  })
  const password = h('input', {
    name: 'password', type: 'password', autocomplete: 'current-password', required: true
  })
  password.value = previous?.elements.password.value ?? ''

  async function submit(event) {
    event.preventDefault()
    if (pending) return
    pending = true
    errorKey = ''
    const body = JSON.stringify({ username: username.value, password: password.value })
    password.value = ''
    render()
    try {
      const response = await fetch('/api/login', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body
      })
      if (response.ok) {
        if (onSuccess) onSuccess()
        else location.replace('/' + location.search + location.hash)
        return
      }
      errorKey = response.status === 401 ? 'invalidLogin' : 'loginUnavailable'
    } catch (error) {
      if (!(error instanceof TypeError)) throw error
      errorKey = 'loginUnavailable'
    } finally {
      pending = false
    }
    render()
    document.querySelector('.login-form [name=password]').focus()
  }

  return h('form', { class: 'login-form', onsubmit: submit },
    h('h1', {}, t('adminSignIn')),
    onSuccess && h('p', { class: 'note' }, t('sessionExpired')),
    field(t('username'), username),
    field(t('password'), password),
    errorKey && h('div', { class: 'notice problem', role: 'alert' }, t(errorKey)),
    h('button', { class: 'primary', type: 'submit', disabled: pending }, t('signIn')),
    onSuccess && h('a', { href: '/login' }, t('discardSession'))
  )
}
