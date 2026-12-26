# ra03: no custom or unknown marks on a plan from a real AI endpoint

On a server whose packages all come from the official repositories, the
plan a real AI endpoint makes (`AI_KEY=real`,
`[ai] endpoint = "https://ai-endpoint.invalid/v1"` with the runner's
`--ai-one` host put in place of the placeholder host in the VM,
`[ai] model = "claude-sonnet-5-5"`) must show no mark of a build or
files of its own and nothing pezate could not measure.

There is no WordPress image in the test images, so this case uses the
stock nginx image (`ub24-btrfs-top/os-nginx/default`: nginx installed
from the Ubuntu archive). The test repository `nginx-ok` stands in for
the official update channel and is listed as official in
`pezate.toml`, with the Ubuntu suites the image was installed from. The
phases end with the approval (`prepare:plan:approve`); the plan is not
run.

Run it only through the VM runner with `--ai-one api.anthropic.com`;
each run counts against the real-AI run limit. See "Real AI endpoint
cases (real-ai)" in `ci/scenarios/README.md` for what is recorded and
for the problems a first run may show.

What is judged (machine facts only, never the AI's wording):

- `after_prepare` and `after_plan`: as ra01.
- `after_approve`, counted on the approval screen by `MARK_COUNTS=yes`
  (the fixed sentences of the screen): `marks:custom=0` (no "replaces a
  build found only in a repository that is not official"),
  `marks:files-changed=0`,
  `marks:unknown=0` (no "installed version found in: not measured" or
  "package files: not measured" line), `marks:target-not-found=0`,
  `marks:not-official=0`, and at least one "installed version found
  in:" line, so a screen that measured nothing cannot pass. The same
  sentences must be absent from the screen. The plan is approved.
