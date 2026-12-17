import { writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { verdictSchema } from './oss-hygiene-review.ts';

const expression = (body: string) => `\${{ ${body} }}`;
const slots = Array.from({ length: 7 }, (_, index) => index + 1);

const setup = (pinned = false) => `      - name: Pin event revisions
        id: target
        env:
          GH_TOKEN: \${{ github.token }}
          PIN_REQUIRED: '${String(pinned)}'
          PIN_BASE: ${pinned ? expression('needs.oss-hygiene-deterministic.outputs.trusted-base') : "''"}
          PIN_SCAN: ${pinned ? expression('needs.oss-hygiene-deterministic.outputs.scan-base') : "''"}
          PIN_HEAD: ${pinned ? expression('needs.oss-hygiene-deterministic.outputs.head') : "''"}
        run: |
          if [ "$PIN_REQUIRED" = true ]; then
            for pin in "$PIN_BASE" "$PIN_SCAN" "$PIN_HEAD"; do
              [[ "$pin" =~ ^[0-9a-f]{40}$ ]] && [ "$pin" != 0000000000000000000000000000000000000000 ] || exit 1
            done
            printf 'trusted-base=%s\\nscan-base=%s\\nhead=%s\\nmerge=false\\n' "$PIN_BASE" "$PIN_SCAN" "$PIN_HEAD" >> "$GITHUB_OUTPUT"
            exit 0
          fi
          test "$(jq -er .repository.default_branch "$GITHUB_EVENT_PATH")" = main
          if [ "$GITHUB_EVENT_NAME" = pull_request_target ]; then
            test "$(jq -er .pull_request.base.ref "$GITHUB_EVENT_PATH")" = main
          fi
          trusted="$(gh api "repos/$GITHUB_REPOSITORY/commits/main" --jq .sha)"
          head="$(jq -er '.pull_request.head.sha // .after | select(test("^[0-9a-f]{40}$") and . != "0000000000000000000000000000000000000000")' "$GITHUB_EVENT_PATH")"
          base="$(jq -r '.pull_request.base.sha // .before // empty' "$GITHUB_EVENT_PATH")"
          merge=false
          if [ "$GITHUB_EVENT_NAME" = pull_request_target ]; then merge=true; fi
          if [ -z "$base" ] || [ "$base" = 0000000000000000000000000000000000000000 ]; then
            base="$trusted"
            merge=true
          fi
          [[ "$trusted" =~ ^[0-9a-f]{40}$ ]] && [[ "$base" =~ ^[0-9a-f]{40}$ ]] || exit 1
          test "$trusted" != 0000000000000000000000000000000000000000
          printf 'trusted-base=%s\\nscan-base=%s\\nhead=%s\\nmerge=%s\\n' "$trusted" "$base" "$head" "$merge" >> "$GITHUB_OUTPUT"

      - name: Check out trusted base code only
        uses: actions/checkout@08eba0b27e820071cde6df949e0beb9ba4906955
        with:
          ref: \${{ steps.target.outputs.trusted-base }}
          fetch-depth: 0
          persist-credentials: false
          submodules: false
          lfs: false

      - name: Provision pinned TypeScript runtime
        uses: oven-sh/setup-bun@735343b667d3e6f658f44d0eca948eb6282f2b76
        with:
          bun-version: 1.3.6

      - name: Assert runtime version
        run: test "$(bun --version)" = 1.3.6

      - name: Require scanner rejection and acceptance canaries
        run: |
          set +e
          printf 'op:/%s/%s/%s\\n' /synthetic-vault synthetic-item field | bun scripts/oss-hygiene.ts --stdin
          bad=$?
          printf 'https://example.com 192.0.2.1\\n' | bun scripts/oss-hygiene.ts --stdin
          good=$?
          set -e
          test "$bad" = 1
          test "$good" = 0

      - name: Fetch head as inert Git data
        id: range
        env:
          BASE_SHA: \${{ steps.target.outputs.scan-base }}
          HEAD_SHA: \${{ steps.target.outputs.head }}
          MERGE_BASE: \${{ steps.target.outputs.merge }}
          FETCH_TOKEN: \${{ github.token }}
        run: |
          AUTH_HEADER="$(printf 'x-access-token:%s' "$FETCH_TOKEN" | base64 | tr -d '\\n')"
          echo "::add-mask::$AUTH_HEADER"
          for revision in "$BASE_SHA" "$HEAD_SHA"; do
            git -c core.hooksPath=/dev/null -c protocol.file.allow=never -c "http.https://github.com/.extraheader=AUTHORIZATION: basic $AUTH_HEADER" fetch --no-tags --no-recurse-submodules "https://github.com/$GITHUB_REPOSITORY.git" "$revision"
            test "$(git rev-parse FETCH_HEAD)" = "$revision"
          done
          base="$BASE_SHA"
          if [ "$MERGE_BASE" = true ]; then
            base="$(git merge-base "$BASE_SHA" "$HEAD_SHA")"
          fi
          [[ "$base" =~ ^[0-9a-f]{40}$ ]] || exit 1
          printf 'base=%s\\n' "$base" >> "$GITHUB_OUTPUT"
          test -f scripts/oss-hygiene.ts
          test -f scripts/oss-hygiene-review.ts
          test -f .github/oss-hygiene/policy.json`;

const attempts = slots.map((slot, index) => {
  const previous = slots.slice(0, index).flatMap((prior) => [
    `steps.classify${String(prior)}.outputs.outcome != 'pass'`,
    `steps.classify${String(prior)}.outputs.outcome != 'block'`,
  ]);
  return `      - name: AI hygiene token slot ${String(slot)}
        id: try${String(slot)}
        if: ${expression(["steps.prepare.outputs.prepared == 'true'", '!cancelled()', `steps.capacity.outputs.slot${String(slot)} == 'true'`, ...previous].join(' && '))}
        continue-on-error: true
        timeout-minutes: 10
        uses: anthropics/claude-code-action/base-action@1d6de8cb0c237e7c15e9e1bdf973826ebae490cc
        env:
          CLAUDE_WORKING_DIR: \${{ runner.temp }}/oss-hygiene-input
          AI_REVIEW_INPUT_ROOT: \${{ runner.temp }}/oss-hygiene-input
        with:
          claude_code_oauth_token: ${expression(`secrets.CLAUDE_CODE_OAUTH_TOKEN_${String(slot)}`)}
          prompt: \${{ steps.prepare.outputs.prompt }}
          settings: \${{ steps.prepare.outputs.settings }}
          show_full_output: false
          use_node_cache: false
          plugins: ''
          plugin_marketplaces: ''
          claude_args: >-
            --model claude-sonnet-5-5
            --effort high
            --max-turns 20
            --tools "Read,Grep,Glob"
            --allowedTools "Read,Grep,Glob"
            --setting-sources user
            --strict-mcp-config
            --mcp-config '{"mcpServers":{}}'
            --no-session-persistence
            --json-schema '${JSON.stringify(verdictSchema)}'

      - name: Classify token slot ${String(slot)}
        id: classify${String(slot)}
        if: \${{ always() && steps.prepare.outputs.prepared == 'true' }}
        env:
          TRY_OUTCOME: ${expression(`steps.try${String(slot)}.outcome`)}
          EXECUTION_FILE: ${expression(`steps.try${String(slot)}.outputs.execution_file`)}
        run: bun scripts/oss-hygiene-review.ts classify`;
});

export const renderOssHygieneWorkflow = () => `name: oss-hygiene
on:
  push:
    branches: ['**']
  pull_request_target:
    branches: [main]
    types: [opened, synchronize, reopened, ready_for_review, edited]
permissions:
  contents: read
concurrency:
  group: oss-hygiene-\${{ github.event_name }}-\${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: \${{ github.event_name == 'pull_request_target' }}
jobs:
  oss-hygiene-deterministic:
    name: \${{ github.event_name == 'pull_request_target' && 'oss-hygiene-deterministic' || 'oss-hygiene-push-deterministic' }}
    if: github.event.deleted != true
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
    outputs:
      trusted-base: \${{ steps.target.outputs.trusted-base }}
      scan-base: \${{ steps.range.outputs.base }}
      head: \${{ steps.target.outputs.head }}
      model_input_sha256: \${{ steps.scan.outputs.model_input_sha256 }}
    steps:
${setup()}

      - name: Scan public detectors without secrets
        id: public-scan
        if: \${{ !(github.repository == 'coderoadpl/zero-trust-ai-bridge' && (github.event_name == 'push' || github.event.pull_request.head.repo.full_name == github.event.pull_request.base.repo.full_name)) }}
        env:
          SCAN_BASE: \${{ steps.range.outputs.base }}
          HEAD_SHA: \${{ steps.target.outputs.head }}
        run: |
          jq '{title: (.pull_request.title // ""), body: (.pull_request.body // "")}' "$GITHUB_EVENT_PATH" > "$RUNNER_TEMP/oss-hygiene-pr.json"
          bun scripts/oss-hygiene-review.ts scan-metadata
          bun scripts/oss-hygiene.ts --diff "$SCAN_BASE" "$HEAD_SHA" --pr-file "$RUNNER_TEMP/oss-hygiene-pr.json"

      - name: Scan with mandatory private dictionary
        id: scan
        if: \${{ github.repository == 'coderoadpl/zero-trust-ai-bridge' && (github.event_name == 'push' || github.event.pull_request.head.repo.full_name == github.event.pull_request.base.repo.full_name) }}
        env:
          SCAN_BASE: \${{ steps.range.outputs.base }}
          HEAD_SHA: \${{ steps.target.outputs.head }}
          OSS_HYGIENE_PRIVATE_TERMS: \${{ secrets.OSS_HYGIENE_PRIVATE_TERMS }}
        run: |
          if [ -z "\${OSS_HYGIENE_PRIVATE_TERMS//[[:space:]]/}" ]; then
            printf '%s\\n' 'Private hygiene dictionary is required for same-repository events.' >&2
            exit 1
          fi
          jq '{title: (.pull_request.title // ""), body: (.pull_request.body // "")}' "$GITHUB_EVENT_PATH" > "$RUNNER_TEMP/oss-hygiene-pr.json"
          bun scripts/oss-hygiene-review.ts scan-metadata
          bun scripts/oss-hygiene.ts --diff "$SCAN_BASE" "$HEAD_SHA" --pr-file "$RUNNER_TEMP/oss-hygiene-pr.json"
          bun scripts/oss-hygiene-review.ts scan-model-input

      - name: Require positive scanner completion
        if: \${{ always() }}
        env:
          COMPLETED: \${{ steps.scan.outputs.completed || steps.public-scan.outputs.completed }}
          FINDINGS: \${{ steps.scan.outputs.findings || steps.public-scan.outputs.findings }}
          LINES: \${{ steps.scan.outputs.lines || steps.public-scan.outputs.lines }}
        run: |
          test "$COMPLETED" = true
          test "$FINDINGS" = 0
          [[ "$LINES" =~ ^[0-9]+$ ]]

  oss-hygiene-plan:
    name: oss-hygiene-plan
    needs: oss-hygiene-deterministic
    if: needs.oss-hygiene-deterministic.result == 'success' && github.event.deleted != true
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
      pull-requests: read
    outputs:
      trusted-base: \${{ steps.target.outputs.trusted-base }}
      scan-base: \${{ steps.range.outputs.base }}
      head: \${{ steps.target.outputs.head }}
      mode: \${{ steps.plan.outputs.mode }}
      matrix: \${{ steps.plan.outputs.matrix }}
      count: \${{ steps.plan.outputs.count }}
      planned: \${{ steps.plan.outputs.planned }}
    steps:
${setup(true)}

      - name: Identify pushes covered by an open pull request
        id: coverage
        if: github.event_name == 'push' && github.repository == 'coderoadpl/zero-trust-ai-bridge'
        env:
          GH_TOKEN: \${{ github.token }}
          HEAD_SHA: \${{ steps.target.outputs.head }}
        run: |
          gh api --paginate --slurp "repos/$GITHUB_REPOSITORY/commits/$HEAD_SHA/pulls?per_page=100" > "$RUNNER_TEMP/oss-hygiene-pulls.json"
          open="$(jq -r --arg sha "$HEAD_SHA" --arg repo "$GITHUB_REPOSITORY" 'any(.[][]; .state == "open" and .head.sha == $sha and .head.repo.full_name == $repo)' "$RUNNER_TEMP/oss-hygiene-pulls.json")"
          printf 'open=%s\\n' "$open" >> "$GITHUB_OUTPUT"

      - name: Plan bounded input parts
        id: plan
        env:
          SCAN_BASE: \${{ steps.range.outputs.base }}
          HEAD_SHA: \${{ steps.target.outputs.head }}
          OPEN_PR: \${{ steps.coverage.outputs.open }}
          MODEL_INPUT_SHA256: \${{ needs.oss-hygiene-deterministic.outputs.model_input_sha256 }}
        run: bun scripts/oss-hygiene-review.ts plan

  oss-hygiene-parts:
    name: oss-hygiene-\${{ github.event_name == 'push' && 'push-' || '' }}part-\${{ matrix.part }}
    needs: [oss-hygiene-deterministic, oss-hygiene-plan]
    if: needs.oss-hygiene-deterministic.result == 'success' && needs.oss-hygiene-plan.outputs.mode == 'evaluate'
    runs-on: ubuntu-24.04
    timeout-minutes: 80
    permissions:
      contents: read
    strategy:
      fail-fast: false
      max-parallel: 2
      matrix: \${{ fromJSON(needs.oss-hygiene-plan.outputs.matrix) }}
    steps:
${setup(true)}

      - name: Prepare complete inert change input
        id: prepare
        env:
          SCAN_BASE: \${{ steps.range.outputs.base }}
          HEAD_SHA: \${{ steps.target.outputs.head }}
          PART: \${{ matrix.part }}
          PART_COUNT: \${{ needs.oss-hygiene-plan.outputs.count }}
          MODEL_INPUT_SHA256: \${{ needs.oss-hygiene-deterministic.outputs.model_input_sha256 }}
        run: bun scripts/oss-hygiene-review.ts prepare

      - name: Detect token capacity
        id: capacity
        env:
${slots.map((slot) => `          SLOT${String(slot)}: ${expression(`secrets.CLAUDE_CODE_OAUTH_TOKEN_${String(slot)}`)}`).join('\n')}
        run: |
${slots.map((slot) => `          [ -n "$SLOT${String(slot)}" ] && echo "slot${String(slot)}=true" >> "$GITHUB_OUTPUT" || echo "slot${String(slot)}=false" >> "$GITHUB_OUTPUT"`).join('\n')}

${attempts.join('\n\n')}

      - name: Revalidate pull request metadata
        if: \${{ always() && github.event_name == 'pull_request_target' }}
        env:
          GH_TOKEN: \${{ github.token }}
        run: |
          pr="$(jq -er .number "$GITHUB_EVENT_PATH")"
          gh api "repos/$GITHUB_REPOSITORY/pulls/$pr" > "$RUNNER_TEMP/oss-hygiene-current.json"
          jq -e --slurpfile current "$RUNNER_TEMP/oss-hygiene-current.json" '
            .pull_request as $event | $current[0] as $now |
            $now.state == "open" and $now.base.sha == $event.base.sha and
            $now.head.sha == $event.head.sha and $now.title == $event.title and
            ($now.body // "") == ($event.body // "")
          ' "$GITHUB_EVENT_PATH" > /dev/null

      - name: Require independent AI verdict for this part
        id: part-gate
        if: \${{ always() }}
        env:
${slots.map((slot) => `          OUTCOME_${String(slot)}: ${expression(`steps.classify${String(slot)}.outputs.outcome`)}`).join('\n')}
        run: bun scripts/oss-hygiene-review.ts gate

      - name: Require positive part completion
        if: \${{ always() }}
        env:
          PREPARED: \${{ steps.prepare.outputs.prepared }}
          VERDICT: \${{ steps.part-gate.outputs.verdict }}
        run: test "$PREPARED" = true && test "$VERDICT" = pass

  oss-hygiene-ai:
    name: \${{ github.event_name == 'pull_request_target' && 'oss-hygiene-ai' || 'oss-hygiene-push-ai' }}
    needs: [oss-hygiene-deterministic, oss-hygiene-plan, oss-hygiene-parts]
    if: \${{ always() && needs.oss-hygiene-deterministic.result == 'success' && github.event.deleted != true }}
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions:
      contents: read
    steps:
      - name: Require every planned part to pass
        env:
          PLAN_RESULT: \${{ needs.oss-hygiene-plan.result }}
          PLANNED: \${{ needs.oss-hygiene-plan.outputs.planned }}
          MODE: \${{ needs.oss-hygiene-plan.outputs.mode }}
          COUNT: \${{ needs.oss-hygiene-plan.outputs.count }}
          PARTS_RESULT: \${{ needs.oss-hygiene-parts.result }}
          EVENT_NAME: \${{ github.event_name }}
        run: |
          test "$PLAN_RESULT" = success
          test "$PLANNED" = true
          case "$MODE" in
            evaluate)
              [[ "$COUNT" =~ ^[1-8]$ ]] && test "$PARTS_RESULT" = success
              ;;
            open-pr|outside-repository)
              test "$EVENT_NAME" = push
              test "$PARTS_RESULT" = skipped
              printf '%s\\n' 'OSS hygiene AI: no model evaluation for this event.'
              ;;
            fork)
              printf '%s\\n' 'OSS hygiene AI: a maintainer must import this change onto a branch of this repository.'
              exit 1
              ;;
            *) exit 1 ;;
          esac
`;

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  writeFileSync(join(import.meta.dirname, '..', '.github', 'workflows', 'oss-hygiene.yml'), renderOssHygieneWorkflow());
}
