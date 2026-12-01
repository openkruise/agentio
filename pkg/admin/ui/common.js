import en from './locales/en.js'
import zh from './locales/zh-CN.js'
import { stringify } from './vendor/yaml-stringify.js'

export const locales = { en: { name: 'English', messages: en }, 'zh-CN': { name: '简体中文', messages: zh } }
const preferred = localStorage.getItem('agentio.locale') || navigator.language
export let locale = Object.keys(locales).find((key) => key.split('-')[0] === preferred.split('-')[0]) || 'en'
export function setLocale(key) {
  locale = key
  localStorage.setItem('agentio.locale', key)
  document.documentElement.lang = key
}
export function t(key, values = {}) {
  const message = locales[locale].messages[key] ?? en[key] ?? key
  return message.replace(/\{(\w+)\}/g, (_, k) => String(values[k]))
}
export function labelFor(group, key) {
  return locales[locale].messages[group + '_' + key] ?? key
}
export function h(tag, attrs = {}, ...children) {
  const node = document.createElement(tag)
  for (const [key, value] of Object.entries(attrs)) {
    if (value == null || value === false) continue
    if (key.startsWith('on')) node.addEventListener(key.slice(2), value)
    else if (key === 'class') node.className = value
    else node.setAttribute(key, value === true ? '' : value)
  }
  node.append(...children.flat(Infinity).filter((c) => c != null && c !== false))
  return node
}
export const btn = (text, handler, attrs = {}) => h('button', { type: 'button', onclick: handler, ...attrs }, text)
export const field = (text, control) => h('label', { class: 'field' }, h('span', {}, text), control)
export const note = (text) => h('p', { class: 'note' }, text)
export const pill = (text) => h('span', { class: 'pill' }, text)
export function select(options, value, onChange, attrs = {}) {
  const node = h(
    'select',
    { onchange: (e) => onChange(e.target.value), ...attrs },
    options.map(([v, text]) => h('option', { value: v }, text))
  )
  node.value = value
  return node
}
export function input(value, onInput, attrs = {}) {
  const node = h('input', { type: 'text', oninput: (e) => onInput(e.target.value), ...attrs })
  node.value = value ?? ''
  return node
}
export function textarea(value, onInput, attrs = {}) {
  const node = h('textarea', { spellcheck: 'false', oninput: (e) => onInput(e.target.value), ...attrs })
  node.value = value
  return node
}
export function details(title, content, open = false) {
  return h('details', { open }, h('summary', {}, title), content)
}
// Kubernetes can store int64 values in arbitrary JSON. Keep their digits across form edits.
export const parseJSON = (text) =>
  JSON.parse(text, (_, value, context) => {
    if (typeof value === 'number' && !Number.isSafeInteger(value) && /^-?\d+$/.test(context?.source))
      return BigInt(context.source)
    return value
  })
export const pretty = (value) =>
  JSON.stringify(value, (_, v) => (typeof v === 'bigint' ? JSON.rawJSON(v.toString()) : v), 2)
export function equal(a, b) {
  if (Object.is(a, b)) return true
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object' || Array.isArray(a) !== Array.isArray(b))
    return false
  return (
    Object.keys(a).length === Object.keys(b).length &&
    Object.keys(a).every((k) => Object.hasOwn(b, k) && equal(a[k], b[k]))
  )
}
let sourceFormat = 'YAML'
export function formatPicker(render) {
  return select(['YAML', 'JSON'].map((format) => [format, format]), sourceFormat, (format) => {
    sourceFormat = format
    render()
  }, { class: 'source-format', 'aria-label': t('sourceFormat') })
}
export function code(value, highlight) {
  const yaml = sourceFormat === 'YAML'
  // Keep invalid inline annotations readable as originally reported by the controller.
  const text = typeof value === 'string' ? value : yaml
    ? stringify(value, {
        compat: 'yaml-1.1', lineWidth: 0,
        // A rule's field locator must distinguish real keys from text inside a multiline response body.
        blockQuote: highlight === undefined ? 'literal' : false, doubleQuotedAsJSON: true
      })
    : pretty(value)
  const key = (yaml ? highlight : JSON.stringify(highlight)) + ':'
  return h(
    'ol',
    { class: 'code' },
    text.split('\n').map((line) =>
      h(
        'li',
        { class: highlight && line.trimStart().replace(/^(?:- )+/, '').startsWith(key) ? 'mark' : '' },
        h('code', {}, line)
      )
    )
  )
}
export async function api(path, body) {
  const resp = await fetch(
    '/api/' + path,
    body === undefined
      ? {}
      : {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body)
        }
  )
  if (resp.status === 401 && resp.headers.get('WWW-Authenticate') === 'Session realm="Agentio"') {
    location.replace('/login')
    throw new Error(t('signIn'))
  }
  if (resp.status === 204) return {}
  const text = await resp.text()
  if (!resp.ok && !resp.headers.get('Content-Type')?.includes('application/json'))
    throw new Error(text.trim() || resp.statusText)
  const result = parseJSON(text)
  if (!resp.ok) {
    const error = new Error(result.error?.message || resp.statusText)
    error.status = result.error
    throw error
  }
  return result
}
export const query = (args) => '?' + new URLSearchParams(args).toString()
export function notices(error) {
  const items = []
  if (error) {
    items.push(
      h(
        'div',
        { class: 'notice problem', role: 'alert' },
        h('strong', {}, t('serviceError')),
        h('p', {}, error.message),
        (error.status?.details?.causes || []).map((c) =>
          h('p', {}, h('code', {}, c.field || ''), ' · ', labelFor('reason', c.reason), ' · ', c.message)
        )
      )
    )
  }
  return items
}
