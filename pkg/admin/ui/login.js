import { field, h, t } from './common.js'

let errorKey = ''
let pending = false

export function loginPage(render) {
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
        location.replace('/' + location.search + location.hash)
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
    field(t('username'), username),
    field(t('password'), password),
    errorKey && h('div', { class: 'notice problem', role: 'alert' }, t(errorKey)),
    h('button', { class: 'primary', type: 'submit', disabled: pending }, t('signIn'))
  )
}
