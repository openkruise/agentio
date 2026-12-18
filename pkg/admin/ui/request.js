import { btn, h, note, t } from './common.js'

// Read the HTTP fields of a pasted command. Never invoke a shell or fetch the URL.
export function parseCurl(command) {
  const words = command.replace(/\\\r?\n/g, ' ').trim().match(/'[^']*'|"(?:\\.|[^"\\])*"|[^\s'"]+|['"]/g)
  if (words?.shift() !== 'curl') return
  let url, method
  const headers = []
  while (words.length) {
    const arg = words.shift()
    const option = ['-H', '--header', '-X', '--request', '--url'].includes(arg)
    let value = option ? words.shift() : arg
    if (!value || value === "'" || value === '"') return
    if (value.startsWith("'")) value = value.slice(1, -1)
    else if (value.startsWith('"')) value = value.slice(1, -1).replace(/\\(["\\])/g, '$1')
    if (arg === '-X' || arg === '--request') method = value
    else if (arg === '-H' || arg === '--header') {
      const colon = value.indexOf(':')
      if (colon < 1) return
      headers.push({ name: value.slice(0, colon).trim(), value: value.slice(colon + 1).trim() })
    } else if (!url && /^https?:\/\//i.test(value)) url = value
    else return
  }
  if (url) return { method: method || 'GET', url, headers }
}

export function importRequest(apply) {
  const command = h('textarea', { rows: 5, 'aria-label': 'cURL', spellcheck: 'false',
    placeholder: "curl 'https://api.example.com/report' -H 'Accept: application/json'" })
  const problem = h('p', { class: 'field-error', role: 'alert' })
  const dialog = h('dialog', { class: 'curl-dialog', 'aria-label': t('importCurl') },
    h('div', { class: 'stack' }, h('h2', {}, t('importCurl')), note(t('curlHelp')), command, problem,
      h('div', { class: 'actions' }, btn(t('close'), () => dialog.close()),
        btn(t('fillRequest'), () => {
          const request = parseCurl(command.value)
          if (!request) {
            problem.textContent = t('invalidCurl')
            return
          }
          dialog.close()
          apply(request)
        }, { class: 'primary' }))))
  dialog.addEventListener('close', () => dialog.remove())
  document.body.append(dialog)
  dialog.showModal()
}
