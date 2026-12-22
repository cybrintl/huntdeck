/** Filters rows on a page by their text. Without script everything stays visible. */
const field = document.querySelector<HTMLInputElement>('#filter')
const rows = [...document.querySelectorAll<HTMLElement>('[data-row]')].map(row => ({ row, text: row.textContent!.toLowerCase() }))
if (field) {
  field.hidden = false
  field.addEventListener('input', () => {
    const words = field.value.toLowerCase().trim().split(/\s+/)
    for (const { row, text } of rows) row.hidden = !words.every(word => text.includes(word))
  })
}
