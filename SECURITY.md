# Security

## Report a problem

Please use [private vulnerability reporting](https://github.com/cybrintl/huntdeck/security/advisories/new) and not a public issue. If that page is not available to you, open an issue that asks for a private contact and leave out the details. Only the newest release gets fixes.

## What HuntDeck protects

People paste command lines from real incidents into this tool. Those can hold names of computers, users and customers, and sometimes passwords. So the first rule is that nothing a user pastes leaves their computer.

| Risk | What is done about it |
| --- | --- |
| Pasted text is sent somewhere | The page has a content security policy that allows connections to its own address only. There are no analytics, no fonts from other sites and no accounts. |
| Pasted text appears in a server log | Links carry the command after the `#`, which browsers do not send. It does stay in the browser history. |
| An alert contains HTML or script | All text is escaped before it is shown, and the policy blocks inline scripts. Tests feed hostile text through every card. |
| A copied note contains a live address | Web addresses and IP addresses in notes are defanged. |
| The browser extension reads pages | It has one permission, for its menu entry. A test fails if more is added. |
| A threat report contains hostile text | Reports are parsed as data. The site shows titles, links and commands, all escaped. |
| An action or a package is replaced | Actions are pinned to a commit, packages to a hash in the lock file. Workflows get only the permissions that they need. |
| A web page talks to a local server | The API accepts only `application/json` and sends no cross-origin headers, so a page on another site cannot use it. |

## What it does not protect against

- The server from `huntdeck serve` has no sign-in. It listens on your own computer unless you say otherwise. If you open it to a network, put it behind your own proxy with authentication and TLS.
- Decisions that you save are kept in the browser without encryption. Anyone with access to your profile can read them.
- An answer can be wrong. See [how often it is right](https://cybrintl.github.io/huntdeck/accuracy/).
