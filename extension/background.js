// The whole extension. It cannot read pages: the browser hands over only the
// text you selected, and only when you choose the menu entry. The text goes
// after the # of the address, a part that browsers do not send to the server.
const PAGE = 'https://cybrintl.github.io/huntdeck/triage/'

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({ id: 'triage', title: 'Check with HuntDeck', contexts: ['selection'] })
})

chrome.contextMenus.onClicked.addListener((info, tab) => {
  const text = (info.selectionText ?? '').trim().slice(0, 30000)
  if (text) chrome.tabs.create({ url: `${PAGE}#c=${encodeURIComponent(text)}`, ...(tab && { index: tab.index + 1 }) })
})

chrome.action.onClicked.addListener(() => chrome.tabs.create({ url: PAGE }))
