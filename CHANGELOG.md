# Changelog

## 2.0.0

### Added

- A measured picture of normal Windows. Answers now say how many of seven clean machines ran the same command, and notice system programs in the wrong folder, with an unusual parent or with options that nobody else used.
- Investigations. Open an export with many events and see a process tree with the ordinary parts folded away, one overall answer and one note for the ticket.
- A public [accuracy page](https://cybrintl.github.io/huntdeck/accuracy/), measured on machines and reports that the answer has not seen. CI fails when a number passes its limit.
- `huntdeck triage` for the command line, with JSON output and exit code 3 for a serious result.
- `huntdeck serve`, the site and an API on your own computer, for playbooks and closed networks.
- A download that needs only Node, and a container image.
- A blog with a new kind of article, which compares one program on clean machines and in break-ins.

### Changed

- "Check my logs" leaves out ordinary Windows activity from the list of rare commands.
- A rare option that normal machines use too no longer counts as a warning sign.

## 1.0.0

- The first version: a daily check of public threat reports against public Sigma rules, with KQL, hunts, log checks and alert triage.
