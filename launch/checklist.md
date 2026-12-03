# Launch Checklist

## T-14 days

- [ ] Freeze features; only bug fixes.
- [ ] Test `docker compose up --build -d` on a clean machine.
- [ ] Test bare-metal quickstart on macOS, Linux, Windows/WSL.
- [ ] Record 90-second demo and 15-second GIF.
- [ ] Take screenshots: Overview, Tools, Result, Cases graph, Watchlist, MCP.
- [ ] Create social preview (1280×640).
- [ ] Confirm MIT license, SECURITY.md, CONTRIBUTING.md, CODE_OF_CONDUCT.md.
- [ ] Add 20 GitHub topics.
- [ ] Create 10 `good first issue` tickets.
- [ ] Verify README quickstart works from a fresh clone.

## T-7 days

- [ ] Publish docs site (MkDocs) and verify links.
- [ ] Publish comparison page and 3 recipes.
- [ ] Publish benchmark page (latency, test count, tool count).
- [ ] Prepare launch posts (HN, Reddit, X, Product Hunt, dev.to).
- [ ] Submit to 5 awesome lists (follow each format exactly).
- [ ] Submit MCP server to MCP registries/directories.
- [ ] Schedule posts for the same day, 08:00–10:00 ET.
- [ ] Brief 20 friendly practitioners; ask for feedback, not stars.

## T-1 day

- [ ] Rebuild Docker image and tag `vX.Y.Z`.
- [ ] Write release notes + changelog.
- [ ] Publish a pre-launch technical post.
- [ ] Confirm demo video upload and captions.
- [ ] Prepare comment bank and FAQ.
- [ ] Check GitHub Actions green.
- [ ] Pin the release and social preview.

## T-0 launch day

- [ ] 08:00 ET — Show HN.
- [ ] 08:30 ET — r/OSINT.
- [ ] 09:00 ET — X/Bluesky thread.
- [ ] 09:30 ET — LinkedIn.
- [ ] 10:00 ET — dev.to technical post.
- [ ] 11:00 ET — Discord/Slack communities, help-first.
- [ ] 14:00 ET — Product Hunt scheduled for next day.
- [ ] Reply to every comment within 2 hours.
- [ ] Track traffic/referrers in GitHub Insights.

## T+1 to T+7

- [ ] Ship a patch release for the top 3 complaints.
- [ ] Reply to all issues and PRs.
- [ ] Publish "What I learned from launch".
- [ ] Submit 5 more awesome-list PRs.
- [ ] Publish the MCP setup guide.
- [ ] Thank contributors publicly.

## T+30

- [ ] Benchmark update.
- [ ] Roadmap vote / discussion.
- [ ] Monthly release cadence.
- [ ] Hosted read-only demo (if ready).
- [ ] Conference/meetup talk submission.
- [ ] Review metrics: stars, installs, MCP usage, repeat users.

## Metrics to record

| Metric | Source |
|---|---|
| Stars / forks / watchers | GitHub API |
| Views / unique visitors | GitHub Traffic |
| Top referrers | GitHub Traffic |
| PyPI downloads | pypistats |
| Docker pulls | GHCR / Docker Hub |
| MCP installs | registry analytics |
| Issues opened/closed | GitHub |
| Time to first response | GitHub |
| Docs views | Plausible/Umami |
| Demo runs | app metrics |

## Go / no-go

Do **not** launch if:

- the quickstart fails on a clean machine;
- the Docker image does not build;
- CI is red on `main`;
- the demo shows a feature that is not in the release;
- active tools can run without the authorization gate;
- the README claims a tool count the registry does not have.

Fix those first. A delayed launch is better than a broken first impression.
