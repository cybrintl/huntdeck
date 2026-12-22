// Runs before the first paint, so the page does not flash in the wrong theme.
document.documentElement.classList.add('js')
try { const theme = localStorage.getItem('huntdeck-theme'); if (theme) document.documentElement.dataset.theme = theme } catch { /* storage is blocked */ }
