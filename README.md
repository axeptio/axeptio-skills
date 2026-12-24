# Axeptio skills

Agent Skills published by Axeptio for developers who integrate Axeptio consent into their apps. They follow the open [Agent Skills](https://agentskills.io) format, so they work in Claude Code and in any agent that loads `SKILL.md` folders.

| Skill                                                            | Use it to                                                                                                                                                                            |
| ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [`axeptio-consent-integrate`](skills/axeptio-consent-integrate/) | Add Axeptio consent to an app, step by step: native iOS/Android SDK, or the headless API from native, React Native, Flutter, Unity; Brands or IAB TCF; WebView sharing               |
| [`axeptio-consent-audit`](skills/axeptio-consent-audit/)         | Audit an existing integration and write a tracked report (`axeptio-consent-audit.md`) with stable finding IDs, severities, `file:line` and guide links; re-run to see what was fixed |

Both skills point to the [Axeptio headless CMP integration guide](https://github.com/axeptio/headless-cmp-client/tree/master/docs) for every step and check. They do not copy it.

## Versions

The skills target mobile API **0.28.0**, native SDK **1.5.0** against guide tag `v0.2.0` (the `guide_ref` in `skills/axeptio-consent-audit/scripts/checks.json`). The `/mobile/*` API is unversioned and changes in place, so check `GET https://headless-api.axeptio.tech/mobile/changelog` before you rely on a detail. The audit resolves the latest SDK and API versions live, and warns when the skill is behind them.

## Install

### Claude Code plugin

```text
/plugin marketplace add axeptio/axeptio-skills
/plugin install axeptio-consent@axeptio-skills
```

### Copy the skills

```bash
git clone https://github.com/axeptio/axeptio-skills.git
cp -R axeptio-skills/skills/* ~/.claude/skills/        # Claude Code, all projects
# or: cp -R axeptio-skills/skills/* <your-app>/.claude/skills/   # one project
```

For other agents, copy the `skills/<name>/` folders to the location your agent loads skills from.

## Use

Ask in plain words, or call a skill by name:

```text
Integrate Axeptio consent in this app with the headless API.
/axeptio-consent-integrate

Audit our Axeptio integration.
/axeptio-consent-audit
```

When installed as a plugin, the commands are namespaced: `/axeptio-consent:axeptio-consent-audit`.

The audit is read-only: the only file it writes is `axeptio-consent-audit.md`. Commit that file and re-run the audit after each fix. Findings move from `NEW` / `OPEN` to `FIXED`, and the progress table gains a row per run.

## Secrets

Never paste a bearer token into the chat or the code. Both skills use placeholders such as `<PROJECT_ID>`, `<CONFIG_ID>` and `<BEARER_TOKEN>`, and expect secrets to come from uncommitted configuration, secure storage or your backend.

## Support and contributions

Axeptio maintains these skills. We do not accept issues or pull requests from outside Axeptio. For help, or to report a gap in the guide, contact Axeptio support at **support@axeptio.eu** or through the [help centre](https://support.axeptio.eu). To report a vulnerability, see [SECURITY.md](./SECURITY.md).

## Maintainers

Open pull requests against `develop`. `main` is what the plugin installs: it changes only through a release pull request from `release/YYYY-MM-DD` (or from `develop` or a `hotfix/<name>` branch), merged with a merge commit. The `Main source guard` check enforces this. `guide_ref` always pins a release tag of the guide, created on its `master` branch.

### Releases

A maintainer approves and merges each release. The rest is automated:

1. Every Monday at 08:00 UTC, `create-release-pr.yml` opens the release pull request into `main`, with the new `CHANGELOG.md` section and the version bump in `marketplace.json`. To release sooner, run the workflow by hand from `main`. If there is nothing to release, it opens nothing.
2. Review the pull request and merge it with a merge commit.
3. `auto-release.yml` then creates the signed tag, the GitHub Release and a sync-back pull request into `develop`. Merge that one with a merge commit too: the next release fails while `develop` is behind `main`.

Good to know:

- **Late fix:** merge it into `develop` and run `create-release-pr.yml` again the same day. It updates the open pull request and replaces its branch, so commits pushed to that branch are lost.
- **Older release pull request:** a run on another day opens a new one and warns about the old one. Close the old one.
- **Failed run:** fix the cause and start the same workflow again. It skips what already exists. `create-release-pr.yml` also fails if `develop` moves while it runs. No new release starts while the last version in `CHANGELOG.md` has no tag. The same goes for a `v*` tag that is not part of the last release: find out who created it, then ask an admin to delete it. The `tags` ruleset blocks this for everyone who is not on its bypass list.
- **Hotfix:** a `hotfix/<name>` merge opens a sync-back pull request, but creates no tag. To release it at once, add the `CHANGELOG.md` section and the version bump to the hotfix.
- **Commit messages are public:** each commit becomes a changelog line, without squashing. `feat` bumps the minor version, a breaking change the major, and the other types the patch. `ci`, `test` and `style` commits are left out.
- **Existing tag:** `auto-release.yml` keeps a tag only if it points at the release commit and the release key signed it. `.github/release-accepted-tags` lists the exceptions, by name and full commit sha.
- **Pause:** delete `.github/release-automation-enabled` from `main`.

The logic lives in `.github/scripts/release/` and the changelog rules in `cliff.toml`. Test them with `python3 -m unittest discover -s .github/scripts/release` (needs [git-cliff](https://git-cliff.org), `gpg` and `jq`).

#### Release credentials

This repository and its run logs are public, so the credentials are out of reach of everything except `main`. Both workflows build without secrets, then a `publish` job checks the result, signs and pushes. Only that job uses the `release` environment.

An admin sets this up once, in this order:

1. Create the environment `release`. Under "Deployment branches and tags", select "Selected branches and tags" and allow the branch `main` only. Do this before you add any secret.
2. Install a GitHub App on this repository, with write access to contents, pull requests and workflows. Each run creates a token for this repository only, which expires after one hour at most.
3. Add the App as a bypass actor on the `tags` ruleset.
4. Add these to the environment, not to the repository or the organization:

| Name                      | Kind     | Value                                                       |
| ------------------------- | -------- | ----------------------------------------------------------- |
| `RELEASE_APP_CLIENT_ID`   | Variable | Client ID of the App                                        |
| `RELEASE_APP_PRIVATE_KEY` | Secret   | Private key of the App (PEM)                                |
| `RELEASE_GPG_PRIVATE_KEY` | Secret   | Signing key of the bot, ASCII-armored, without a passphrase |
| `RELEASE_BOT_EMAIL`       | Variable | Email of the bot, as written in the signing key             |

GitHub shows the commits and tags as verified only if the bot's GitHub account has the public key and has verified that email address. If you replace the signing key, keep the old public key on the account.

### Changes to the skills

Keep `SKILL.md` short: checks and steps live in `references/`, and every row links to a guide section.

The native SDK checks of the audit run in `skills/axeptio-consent-audit/scripts/` (Python 3.12, standard library only). Change a check there, add or update its fixture expectation in `tests/expected/`, and run:

```bash
python3 -m unittest discover -s tests
```

CI also enforces coverage (lines, statements and functions ≥ 90%, branches ≥ 85%) and checks every guide link against the pinned guide tag.

## License

[MIT](./LICENSE)
