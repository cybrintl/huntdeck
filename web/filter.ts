/** Filters the behavior table. Without script the full table stays readable. */
const form = document.querySelector<HTMLFormElement>('#filters')
const rows = [...document.querySelectorAll<HTMLTableRowElement>('#behaviors tbody tr')]
const total = document.querySelector('#shown')

function apply(): void {
  const data = new FormData(form!)
  const text = String(data.get('q') ?? '').trim().toLowerCase()
  const outcome = String(data.get('outcome') ?? '')
  const platform = String(data.get('platform') ?? '')
  let shown = 0
  for (const row of rows) {
    const visible = (!outcome || row.dataset.outcome === outcome) && (!platform || row.dataset.platform === platform) &&
      (!text || row.textContent!.toLowerCase().includes(text))
    row.hidden = !visible
    if (visible) shown++
  }
  if (total) total.textContent = `${shown} of ${rows.length}`
  const query = new URLSearchParams([...data].flatMap(([key, value]) => (value ? [[key, String(value)]] : [])))
  history.replaceState(null, '', query.size ? `?${query}` : location.pathname)
}

if (form) {
  form.hidden = false
  for (const [key, value] of new URLSearchParams(location.search)) {
    const control = form.elements.namedItem(key)
    if (control instanceof HTMLInputElement || control instanceof HTMLSelectElement) control.value = value
  }
  form.addEventListener('input', apply)
  form.addEventListener('submit', event => event.preventDefault())
  apply()
}
