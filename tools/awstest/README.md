# AWS end-to-end test

Runs the static `ebpf-fix-latency-tool` binary on real EC2 instances, one pair per supported OS, and
checks that it measures real traffic correctly. A run takes about 10 minutes and, with the default
targets, costs well under 1 USD.

| Target | AMI | Kernel | Expected |
|---|---|---|---|
| `al2023-k612` | Amazon Linux 2023, kernel 6.12 | 6.12 | pass |
| `al2023-k61` | Amazon Linux 2023, kernel 6.1 | 6.1 | refuses to start with a clear error |
| `ubuntu2404` | Ubuntu 24.04, current image | current AWS kernel (7.0 in Dec 2026) | pass |
| `ubuntu2404-k68` | Ubuntu 24.04, fixed 2024-12-18 image | 6.8 AWS kernel (the floor) | pass |

Targets with a kernel listed are checked to boot that kernel before testing (`kernel` in
`terraform/variables.tf`); nothing is installed to get it.
| `ubuntu2604`, `debian13` | optional, `--optional` | | pass |

Each "pass" target gets a server, which runs the tool plus `test-load/server.py`, and a client, which runs
`test-load/client.py`. For each scenario in `scenarios.json`:

- **serve/drive**: the client sends N orders over the VPC to the server. The tool, attached to the server's
  network interface, must see exactly N requests and N replies, match at least 99% of them, report no
  errors, and remove its tc hooks on exit. The client must get every reply.
- **loopback**: the same on the server's `lo`, as a smoke test (matching on `lo` is not deterministic).
- **batch12** is expected to fail (XFAIL): the parser extracts at most 7 tag-11 values per packet.

## Safety

- **Everything created is in `terraform/`, and Terraform only creates.** A run's plan is saved,
  summarized and applied exactly as reviewed. `run.sh` refuses a plan that would change or delete
  anything. Resources are 1 VPC, subnet, internet gateway, route table, security group and key pair,
  plus the instances. No NAT gateway, Elastic IP, load balancer, IAM role or extra volume is created.
- **One account per run.** `plan` prints the account your credentials resolve to and pins it to the run.
  Terraform refuses any other account, and so does `run.sh` before `apply`, `test` and `destroy`, even if
  the environment changes in between. To pin the account in advance as well, set `FIXLAT_AWS_ACCOUNT`.
- **Instances terminate themselves.** Each one powers off `FIXLAT_TTL_MINUTES` (default 90) after boot,
  and power-off means terminate. This holds even after a reboot, and even if this machine or session
  dies. Whatever is left after that costs nothing.
- **Teardown is verified.** `destroy` runs Terraform destroy, then confirms through the AWS API that
  nothing tagged with the run's id remains. `all` destroys on any exit, including failure and Ctrl+C.
- **Leftovers block new runs.** `plan` refuses to start while anything tagged `Project=fixlat-awstest`
  exists in the region.
- **SSH is open to this machine's address only**, with a throwaway key generated for the run.

## Prerequisites

`aws` CLI v2, `terraform` 1.5+, `ansible-playbook` 2.14+, `python3`, `docker` (to build the static binary
in Ubuntu 24.04; or pass `--binary` with a release binary), and AWS credentials in the usual environment
variables:

```bash
export AWS_PROFILE=my-profile AWS_REGION=us-east-1    # or AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY/...
aws sso login                                         # if it is an SSO profile
```

An SSO session must last the whole run. If it expires before `destroy`, the destroy fails. The
instances still terminate on their timer; log in again and run `./run.sh sweep`.

## Use

```bash
./run.sh check                  # anything left over from earlier runs? (read-only)
./run.sh all                    # plan, ask, apply, test, report, destroy
```

Or step by step:

```bash
./run.sh plan                   # prints RUN_ID, the resources and a cost estimate
less work/$RUN_ID/plan.txt      # the full plan
./run.sh apply   $RUN_ID
./run.sh test    $RUN_ID
./run.sh report  $RUN_ID        # exit 1 if anything FAILed
./run.sh destroy $RUN_ID        # always, even if test failed
```

Everything about a run is in `work/$RUN_ID/` (gitignored): Terraform state, key, inventory, Ansible log,
and `results/<host>/<test>/` with the tool's output, the request log and `result.json` for every test.
For a host that produced no results, `results/<host>.console.txt` holds its serial console.

## Cleaning up

```bash
./run.sh check --all-regions    # what is tagged Project=fixlat-awstest anywhere
./run.sh sweep                  # destroy every applied, not yet destroyed run in work/
./run.sh purge $RUN_ID          # last resort if work/$RUN_ID is gone: delete by tag (asks first)
```

`purge` only touches resources tagged both `Project=fixlat-awstest` and `RunId=$RUN_ID`.

## Reading results

`report` prints one line per test. In this table, "tool" means `ebpf-fix-latency-tool`.

| Status | Meaning |
|---|---|
| PASS | All checks passed. |
| FAIL | A check failed, or the result is missing (the host was unreachable or the test did not run). |
| XFAIL | The test failed in the way a known limitation predicts. Does not fail the run. |
| XPASS | The test passed despite being expected to fail. The limitation may be fixed; remove the xfail. |

A note such as `12 replies drained before their request` on a PASS is known behaviour. The tool reads
its ingress and egress ring buffers in turn. A reply can therefore be read before its request and stay
unmatched. This happens to a few in 10,000 requests at about 100 us round trip.
