---
name: aws-e2e-test
description: Test the current ebpf-fix-latency-tool build end to end on real AWS EC2 hosts (Amazon Linux 2023, Ubuntu 24.04 including the 6.8 floor kernel, and an unsupported-kernel check), then tear everything down and verify no AWS resources are left. Use when asked to test, validate or smoke-test the tool on AWS or real VMs/OSes before a release, or to check for or clean up leftover AWS test resources.
---

# AWS end-to-end test

The harness is in `tools/awstest/`. Read its `README.md` first; it explains what gets created, the
checks, and how to read results. This skill covers how to run it safely as an agent.

The user pays for the cloud resources. Their standing rules:
- Be very careful about what gets created and deleted.
- Show a reviewable plan before creating anything.
- After every run, verify that nothing is left, even if the session was interrupted.

## Non-negotiable gates

1. **Credentials come from the environment the user set.** AWS_PROFILE or access keys, and AWS_REGION or
   AWS_DEFAULT_REGION, as usual. Never set or switch them yourself, and never pick a profile from
   `~/.aws/config`. If they are missing or expired, ask the user to fix their environment (for SSO:
   `! aws sso login`). Note that the user's shell and your Bash tool may not share an environment.
2. **Leftovers first.** Run `./run.sh check` before anything else, plus `--all-regions` on the first run of
   a session. Also look for `work/*/applied` without a matching `work/*/destroyed`: those are runs that
   may never have been destroyed. If anything shows up, report it and ask before running `sweep` or `purge`.
3. **Approval before apply.** Run `./run.sh plan`, then show the user the account (and alias), region,
   resource counts, instance list and cost estimate it prints. Point them to `work/<RUN_ID>/plan.txt`. Ask, as a separate final
   paragraph, whether to create exactly those resources. Only then run `./run.sh apply <RUN_ID>`. Never
   pass `--yes` to `all` on the user's behalf.
4. **Destroy is unconditional.** Once `apply` has started, `destroy` must run whatever happens: test
   failure, your own error, or a tool timeout. Chain it so it cannot be skipped:
   ```bash
   ./run.sh test $R; ./run.sh report $R; ./run.sh destroy $R
   ```
   Only keep hosts up for live debugging if the user asks. Instances still terminate on their own TTL.
5. **Verify after.** After `destroy`, run `./run.sh check` and say explicitly in your reply that nothing
   tagged `Project=fixlat-awstest` remains, or list what does.

## Running

```bash
cd tools/awstest
./run.sh check
./run.sh plan                    # builds the static binary in Docker (Ubuntu 24.04) unless --binary is given
# gate 3: user approves
./run.sh apply $R                # about 2-3 min
./run.sh test $R; ./run.sh report $R; ./run.sh destroy $R    # about 5-8 min: run in the background
./run.sh check
```

`test` can come close to the Bash tool timeout. Run the
chained `test; report; destroy` with `run_in_background`, and wait for the notification. Do not poll it.

To test a release instead of the working tree, pass `--binary` with the release zip's
`ebpf-fix-latency-tool`. Do not build the static binary on the host: Debian 13's libelf needs `-leu`.

## Diagnosing failures

Start from `work/$R/summary.json` and the `report` table, then open the failing test's directory under
`work/$R/results/<host>/<test>/`:

| File | Contents |
|---|---|
| `result.json` | The checks that failed, the parsed counters, and `notes` |
| `tool.log` | The tool's own output, including its `[fixlat]`, `[traffic]` and `[pending]` lines |
| `requests.log` | Matched requests |
| `client.log`, `server.log` | Load generator output |

Common patterns:
- **`no result`**: the host was unreachable or the play failed before the test ran. See `work/$R/ansible.log`.
  `results/<host>.console.txt` has the serial console of a host that never answered. A failed
  "Check the host runs the kernel under test" means the image no longer boots the kernel listed in
  `terraform/variables.tf`.
- **`tool did not attach: ...`**: the tool's last line is quoted, for example the kernel check or a verifier
  rejection on that kernel. For verifier problems, use the `verifier-aware` skill and reproduce locally.
- **`inbound`/`outbound` below N on a non-xfail scenario**: packets carrying more tags than the parser
  reaches, which can happen if GRO merged segments. Compare the `[traffic]` hook counts with the scanned
  counts.
- **A note about replies drained before their request**: known drain-order behaviour (README). It is a
  failure only below 99%.

Report per target: OS, kernel, and the PASS/FAIL/XFAIL counts. Quote failures with their evidence from
the files above. Separate product bugs from harness or infrastructure problems.
