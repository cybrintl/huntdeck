# Operations

## First run

1. In the repository settings, open Pages and set the source to GitHub Actions. The custom domain is set on the same page, and `url` in `config/site.json` has to match it.
2. Edit `config/site.json`. The author name and link appear in the footer of every page.
3. Open the Actions tab, choose Daily, and run it with `pages` set to 10. That fills the ledger from feed archives. Later runs need no input.

GitHub disables schedules in repositories with no activity for 60 days. The daily data commit counts as activity.

## Secrets and variables

All are optional.

| Name | Kind | Effect |
| --- | --- | --- |
| `LLM_API_KEY` | Secret | Key for an OpenAI-compatible endpoint that drafts the source-report summary |
| `LLM_BASE_URL` | Variable | Base URL of that endpoint, without `/chat/completions` |
| `LLM_MODEL` | Variable | Model name at that endpoint |

All three `LLM_` values are needed to turn the summary on. Without them the brief quotes the publisher's feed description, and no model is involved anywhere. GitHub Models was retired in July 2026, so there is no built-in provider. Google AI Studio is one provider with a free tier and an OpenAI-compatible endpoint, `https://generativelanguage.googleapis.com/v1beta/openai`. Check its current limits and data terms.

## Where articles appear

They go to the blog and its RSS feed. Bing and other engines that use IndexNow are told about each new one. The key in `config/site.json` is public by design. Google does not take part, so add the sitemap in Google Search Console.

To read each article first, remove the `schedule` trigger and start the workflow yourself.

## Schedule

The workflow runs at 05:23 and 11:47 UTC. GitHub can delay or drop scheduled runs, so the second one is a spare. It refreshes the data and writes a brief only if there is none for the day.

## Articles

The schedule picks one subject a day. On Tuesdays it compares one program on clean machines and in break-ins, on Fridays it counts the open gaps, and on other days it takes a report. To write a comparison yourself, run `npm run huntdeck -- article rundll32`.

The byline comes from `config/site.json`. Set `author.name` and `author.url` to the name and profile that you want readers to see.

## Accuracy

`npm run measure` needs a finished build. It writes `data/accuracy.json`, which the accuracy page shows, and fails when a number passes a limit in `src/cli/measure.ts`. To rebuild the picture of normal from other logs, put one JSON Lines file for each machine in a folder and run `npm run huntdeck -- baseline <folder>`. Each line needs `id` 1, `CommandLine`, `Image` and `ParentImage`.

## Release

Change the version in `package.json`, add a section to `CHANGELOG.md`, merge, and run the Release workflow. It publishes a zip and a container image.

## When a run fails

| Symptom | Cause |
| --- | --- |
| `every source failed` | Network trouble on the runner. Run it again |
| `refusing to publish verdicts` | SigmaHQ changed its layout, and too few rules compiled |
| Conformance test fails | A new Sigma feature or an engine bug. The failing rule is named in the log |
| Warning `brief rejected by house style` | A sentence broke a rule in `src/editorial/style.ts`. The log quotes it, and the next subject is used instead |

A single failing feed is reported and skipped. Its articles are picked up on the next run.
