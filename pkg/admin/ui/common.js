import en from './locales/en.js'
import zh from './locales/zh-CN.js'
import { stringify } from './vendor/yaml-stringify.js'

export const locales = { en: { name: 'English', messages: en }, 'zh-CN': { name: '简体中文', messages: zh } }
const preferred = localStorage.getItem('agentio.locale')
export let locale = Object.hasOwn(locales, preferred) ? preferred : 'en'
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
export function details(title, content, open = false) {
  return h('details', { class: 'detail-panel', open }, h('summary', {}, title), content)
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
export let sourceFormat = 'YAML'
export function formatPicker(render) {
  return select(['YAML', 'JSON'].map((format) => [format, format]), sourceFormat, (format) => {
    sourceFormat = format
    render()
  }, { class: 'source-format', 'aria-label': t('sourceFormat') })
}
export const toYAML = (value, highlight = false) => stringify(value, {
  compat: 'yaml-1.1', lineWidth: 0,
  // Don't mistake text inside a multiline response for an actual field.
  blockQuote: highlight ? false : 'literal', doubleQuotedAsJSON: true
})

export function syntax(line) {
  const parts = /^(\s*(?:- )*)("[^"]+"|[\w./-]+)(:\s*|:$)(.*)$/.exec(line)
  if (!parts) return line
  const [, indent, key, colon, value] = parts
  return [indent, h('span', { class: 'syntax-key' }, key), colon,
    /^(true|false|null|-?\d+),?$/.test(value) ? h('span', { class: 'syntax-literal' }, value) : value]
}

export function code(value, highlight, format = sourceFormat, matchIndex) {
  const yaml = format === 'YAML'
  const text = typeof value === 'string' ? value : yaml ? toYAML(value, highlight !== undefined) : pretty(value)
  const key = (yaml ? highlight : JSON.stringify(highlight)) + ':'
  // Count only clauses containing the field. A clause may omit paths or methods.
  const clause = matchIndex != null && ['methods', 'paths'].includes(highlight)
  let skip = clause ? value.match.slice(0, matchIndex).filter(m => Object.hasOwn(m, highlight)).length : 0
  return h('ol', { class: 'code' }, text.split('\n').map(line => {
    const field = highlight && line.trimStart().replace(/^(?:- )+/, '').startsWith(key)
    const mark = field && (!clause || skip-- === 0)
    return h('li', { class: mark ? 'mark' : '' }, h('code', {}, syntax(line)))
  }))
}

export function sourceTools(container) {
  const getCode = () => document.querySelector(container + ' .code')
  return h('div', { class: 'source-tools' },
    btn(t('copy'), async ({ currentTarget }) => {
      const text = Array.from(getCode().children, line => line.textContent).join('\n')
      try {
        await navigator.clipboard.writeText(text)
        currentTarget.textContent = t('copied')
      } catch (error) {
        if (error.name !== 'NotAllowedError') throw error
        currentTarget.textContent = t('copyDenied')
      }
    }, { class: 'compact', disabled: !navigator.clipboard }),
    btn(t('expand'), () => {
      const dialog = h('dialog', { class: 'reader', 'aria-label': t('source') },
        btn(t('close'), () => dialog.close(), { class: 'compact' }), getCode().cloneNode(true))
      dialog.addEventListener('close', () => dialog.remove())
      document.body.append(dialog)
      dialog.showModal()
    }, { class: 'compact' }))
}

export function differences(before, after, left, right) {
  const rows = []
  function visit(a, b, path) {
    if (a === '[REDACTED]' || b === '[REDACTED]') {
      rows.push(h('div', { class: 'delta-hidden' }, h('code', {}, path), t('redacted')))
    } else if (a && b && typeof a === 'object' && typeof b === 'object' && Array.isArray(a) === Array.isArray(b)) {
      for (const key of new Set([...Object.keys(a), ...Object.keys(b)])) {
        visit(Object.hasOwn(a, key) ? a[key] : undefined, Object.hasOwn(b, key) ? b[key] : undefined,
          Array.isArray(a) ? path + '[' + key + ']' : [path, key].filter(Boolean).join('.'))
      }
    } else if (!Object.is(a, b)) {
      rows.push(h('div', {}, h('code', { class: 'diff-path' }, path),
        a !== undefined && h('pre', { class: 'delta-removed' }, '− ' + pretty(a)),
        b !== undefined && h('pre', { class: 'delta-added' }, '+ ' + pretty(b))))
    }
  }
  visit(before, after, '')
  return h('div', { class: 'diff' }, h('div', { class: 'tokens' },
    h('span', { class: 'pill delta-removed' }, '− ' + left), h('span', { class: 'pill delta-added' }, '+ ' + right)),
    rows.length ? rows : note(t('noChanges')))
}

export async function api(path, body) {
  const request = () => fetch('/api/' + path, body === undefined ? {} : {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
  })
  let resp = await request()
  if (resp.status === 401 && resp.headers.get('WWW-Authenticate') === 'Session realm="Agentio"') {
    if (path === 'session' || path === 'logout') {
      location.replace('/login' + location.search + location.hash)
      throw new Error(t('signIn'))
    }
    const { renewSession } = await import('./login.js')
    await renewSession()
    resp = await request()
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
