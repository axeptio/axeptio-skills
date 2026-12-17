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

Open pull requests against `develop`. `main` is what the plugin installs: it changes only through a release pull request from `develop` (or a `hotfix/<name>` branch), merged with a merge commit. The `Main source guard` check enforces this. `guide_ref` always pins a release tag of the guide, created on its `master` branch.

Keep `SKILL.md` short: checks and steps live in `references/`, and every row links to a guide section.

The native SDK checks of the audit run in `skills/axeptio-consent-audit/scripts/` (Python 3.12, standard library only). Change a check there, add or update its fixture expectation in `tests/expected/`, and run:

```bash
python3 -m unittest discover -s tests
```

CI also enforces coverage (lines, statements and functions ≥ 90%, branches ≥ 85%) and checks every guide link against the pinned guide tag.

## License

[MIT](./LICENSE)
