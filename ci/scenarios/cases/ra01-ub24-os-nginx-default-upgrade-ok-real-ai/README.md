# ra01: an nginx upgrade planned by a real AI endpoint, applied

s01 with the plan made by a real AI endpoint (`AI_KEY=real`,
`[ai] endpoint = "https://ai-endpoint.invalid/v1"` with the runner's
`--ai-one` host put in place of the placeholder host in the VM,
`[ai] model = "claude-sonnet-5-5"` in this case's `pezate.toml`) instead
of a recorded answer. The synthetic notice and the test repository
(`nginx-ok`) are those of s01. The person runs only `pezate show` and
`pezate approve`; no second stage is asked for.

Run it only through the VM runner with `--ai-one api.anthropic.com`;
each run counts against the real-AI run limit. See "Real AI endpoint
cases (real-ai)" in `ci/scenarios/README.md` for what is recorded and
for the problems a first run may show.

What is judged (machine facts only, never the AI's wording):

- `after_prepare`: the runner placed the key file (`ai-key:real-present`;
  its content is never read).
- `after_plan`: one planner run with the endpoint submitted a plan
  (`model_backend` with `chat_completions`, `api.anthropic.com` and the
  model, then `model_request`, `model_response`, `plan_made`,
  `plan_submitted`; no `model_error`, `plan_refused`, hand-off or
  `submit_failed`); the token counts are there and not 0; the
  connection record shows packets of the planner's user only to the
  endpoint's address on TCP 443 (and the local resolver stub), none
  elsewhere, no IPv6.
- `after_approve`: the screen has the fixed headings of the facts,
  `nginx`, no second stage, no custom-build mark, no pattern-pin mark.
- `after_run`: the plan is `done`, nginx at the test repository's
  version and active, with the executor's audit events of s01.

Recorded, not judged: the AI usage per call in `real-ai-usage.json`, the
destinations in `ai-conn.txt`, the counts of marks (`marks:*`) and the
screen's origin lines (`screen:*`).
