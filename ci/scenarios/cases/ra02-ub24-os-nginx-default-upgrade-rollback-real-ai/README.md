# ra02: an nginx upgrade planned by a real AI endpoint, rolled back

s02 with the plan made by a real AI endpoint (`AI_KEY=real`,
`[ai] endpoint = "https://ai-endpoint.invalid/v1"` with the runner's
`--ai-one` host put in place of the placeholder host in the VM,
`[ai] model = "claude-sonnet-5-5"` in this case's `pezate.toml`) instead
of a recorded answer. The test repository is s02's `nginx-broken`: it
offers a modified test build of nginx that does not stay active, so the
default health check (units still active) fails whatever checks the
AI's plan adds, the executor rolls back to the snapshot of step 0 and
asks for a reboot.

Run it only through the VM runner with `--ai-one api.anthropic.com`;
each run counts against the real-AI run limit. See "Real AI endpoint
cases (real-ai)" in `ci/scenarios/README.md` for what is recorded and
for the problems a first run may show.

What is judged (machine facts only, never the AI's wording):

- `after_prepare` and `after_plan`: as ra01 (the key file placed, one
  planner run with the endpoint submitted a plan, tokens counted, the
  planner's packets only to the endpoint's address on TCP 443 and the
  local resolver stub).
- `after_approve`: the fixed headings of the facts, `nginx`, no
  custom-build mark, no pattern-pin mark.
- `after_run`: `awaiting_reboot`, after `snapshot_recorded`,
  `rolling_back` and `rollback_result`; never `done` or
  `needs_attention`.
- `after_reboot`: `rolled_back`, nginx back at the version installed
  before and active.

Unlike s02, `verifying` is not required to be absent: s02's recorded
plan restarts nginx and checks it at once, while the AI's plan may
order its steps and checks otherwise. The rollback path is judged by
the events above.
