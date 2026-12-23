# Contributing

## A wrong verdict

Open an issue with the command, the verdict and the rule you expected. If you can, add a case to `test/engine.test.ts`. Engine changes must keep every SigmaHQ regression event passing.

## A new source

Add it to `config/sources.json`. A good source publishes original intrusion research with commands in text. Set `paged` if the feed supports `?paged=2`.

## An analyst note

`knowledge/programs.yml` holds what normal and odd use of a program looks like. Notes need experience with the program and a link to its documentation. Keep them to two sentences each.

`knowledge/hunts.yml` holds the ready-made hunts. Each needs one question that logs can answer, three to five steps, and a pattern that finds real commands in the reports.

`knowledge/attack.json` comes from MITRE. Refresh it with `tools/attack.py` when ATT&CK has a new version.

`knowledge/picks.yml` lists the gaps on the home page. Search the Sigma rules yourself before adding one.

## Writing

`npm run lint:prose` enforces the house style on briefs, notes and documentation. Use plain verbs, short sentences and no claims that the data does not support.

## Before a pull request

```sh
npm run typecheck && npm test && npm run lint:prose && npm run build && npm run measure
```
