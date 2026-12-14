# Maintainer mode

Run SupLens on a schedule in the repository of the package you maintain. Every hour it looks at
the releases published on npm since the last run and checks each one against the previous release
and against your repository. If a release looks wrong, for example a version you never tagged
that adds a `postinstall` script and reads `~/.npmrc`, it opens an issue in your repository, so
GitHub notifies you within the hour.

## Setup

Add `.github/workflows/suplens.yml` to your repository:

```yaml
name: SupLens

on:
  schedule:
    - cron: "17 * * * *" # every hour
  workflow_dispatch:

# One run at a time, scheduled or manual: overlapping runs could open the same issue twice.
concurrency:
  group: suplens
  cancel-in-progress: false

permissions:
  contents: read
  issues: write

jobs:
  watch:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: criptore/SupLens@main
```

That's it: no account, no server, and nothing leaves GitHub except requests to the npm registry.

## Options

| Input | Default | What it does |
| --- | --- | --- |
| `packages` | name in `package.json` | Space-separated npm packages to watch (useful for monorepos). |
| `manifest` | `package.json` | Where to read the package name from. |
| `since-hours` | `25` | How far back to look. Keep the default even with an hourly schedule: scheduled runs can be delayed or fail, and an issue is only opened once per release (see below). |
| `fail-on` | `suspicious` | `review` also raises an alarm for medium findings. |
| `create-issues` | `true` | Set to `false` to only fail the run and write the job summary. |
| `github-token` | `github.token` | Reads your source (private repositories work) and opens issues. |

## Good to know

- **Public repositories have public issues.** An issue only says that SupLens flagged the release
  and why. If you'd rather keep alarms private, set `create-issues: false` and rely on failed-run
  notifications.
- **Tag your releases** (`v1.2.3`, `1.2.3` or `name@1.2.3`) or publish from a clean, pushed Git
  checkout so npm records the commit. In maintainer mode, a release that matches neither a
  commit nor a tag of your repository is treated as suspicious and opens an issue: that is
  exactly what a release published with a stolen token looks like.
- **One issue per release** is based on the issue title, read at the start of each run. Keep
  the `concurrency` group above: two runs at the same time could both open an issue. If you run
  `suplens watch` from somewhere else too (another workflow, a cron job), give it the same group
  or expect the occasional duplicate. Once its issue exists, a flagged release is listed as
  "already reported" and no longer fails later runs.
- **Incomplete checks don't pass silently.** If GitHub or npm can't be reached, the run fails and
  the job summary says which part didn't run, even when everything else looked fine.
- **False alarm?** Close the issue, and please
  [tell us](https://github.com/criptore/SupLens/issues/new?template=false_alarm.md) so the rules
  get better.
