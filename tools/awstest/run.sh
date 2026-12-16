#!/usr/bin/env bash
# shellcheck disable=SC2016  # backticks in --query strings are JMESPath literals, not shell
# End-to-end test of ebpf-fix-latency-tool on real EC2 hosts. See README.md for the full picture.
#
#   run.sh check   [--all-regions]   list anything tagged Project=fixlat-awstest (read-only)
#   run.sh plan                      new run: build the binary, write and summarize a Terraform plan
#   run.sh apply   RUN_ID            create exactly what that saved plan shows
#   run.sh test    RUN_ID            run the Ansible playbook, fetch results
#   run.sh report  RUN_ID            summarize results (exit 1 on any FAIL)
#   run.sh destroy RUN_ID            destroy the run, then verify nothing of it is left
#   run.sh sweep                     destroy every run that still has state, then check
#   run.sh purge   RUN_ID            last resort when a run's local state is lost: delete by tag (asks first)
#   run.sh build   [OUT]             only build the static binary (default OUT: work/ebpf-fix-latency-tool)
#   run.sh all     [--yes]           check, plan, confirm, apply, test, report, destroy (destroy runs on any exit)
#
# AWS access comes from the usual environment: AWS_PROFILE or AWS_ACCESS_KEY_ID/..., and AWS_REGION,
# AWS_DEFAULT_REGION or the profile's region. plan prints the account those resolve to and pins it to the run: apply, test and
# destroy refuse to touch any other account. FIXLAT_AWS_ACCOUNT, if set, must match at plan time too.
# Optional: --binary PATH (static ebpf-fix-latency-tool; default: build in an Ubuntu 24.04 container),
#           --ssh-cidr A.B.C.D/32 (default: this machine's public IP), --optional (Ubuntu 26.04, Debian 13),
#           FIXLAT_TTL_MINUTES (default 90), FIXLAT_PRICE_PER_HOUR (cost estimate, default 0.09 USD).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="$HERE/work"
PROJECT_TAG="fixlat-awstest"

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-}}"
ACCOUNT="${FIXLAT_AWS_ACCOUNT:-}"
TTL="${FIXLAT_TTL_MINUTES:-90}"
PRICE="${FIXLAT_PRICE_PER_HOUR:-0.09}"
BINARY=""
SSH_CIDR=""
OPTIONAL=false
YES=false
ALL_REGIONS=false

die() { echo "error: $*" >&2; exit 1; }
say() { echo "== $*"; }

args=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --binary) BINARY="$(realpath "$2")"; shift 2 ;;
        --ssh-cidr) SSH_CIDR="$2"; shift 2 ;;
        --optional) OPTIONAL=true; shift ;;
        --yes) YES=true; shift ;;
        --all-regions) ALL_REGIONS=true; shift ;;
        -h|--help) sed -n '3,21p' "$0"; exit 0 ;;
        *) args+=("$1"); shift ;;
    esac
done
set -- "${args[@]+"${args[@]}"}"
CMD="${1:-}"; RUN_ID="${2:-}"

aws_() { aws --region "$REGION" "$@"; }

need_settings() {
    [[ -n "$REGION" ]] || REGION="$(aws configure get region 2>/dev/null || true)"   # the profile's region, as the CLI does
    [[ -n "$REGION" ]] || die "set AWS_REGION (or AWS_DEFAULT_REGION, or a region in the profile)"
    local actual
    actual="$(aws sts get-caller-identity --query Account --output text 2>/dev/null)" ||
        die "no valid AWS credentials in this environment (AWS_PROFILE=${AWS_PROFILE:-unset}; for SSO: aws sso login)"
    if [[ -z "$ACCOUNT" ]]; then
        ACCOUNT="$actual"
    elif [[ "$actual" != "$ACCOUNT" ]]; then
        die "credentials are for account $actual, but ${RUN_ID:+run $RUN_ID}${RUN_ID:-FIXLAT_AWS_ACCOUNT} expects $ACCOUNT: refusing"
    fi
}

run_dir() {
    [[ -n "$RUN_ID" ]] || die "missing RUN_ID"
    [[ -d "$WORK/$RUN_ID" ]] || die "no such run: $WORK/$RUN_ID"
    echo "$WORK/$RUN_ID"
}

# Read-only: everything carrying the project tag. With a run id, only that run's resources.
# Terminated instances are excluded (they cost nothing and vanish on their own).
list_tagged() {
    local region="$1" run="${2:-}"
    local f=(--filters "Name=tag:Project,Values=$PROJECT_TAG")
    [[ -n "$run" ]] && f+=("Name=tag:RunId,Values=$run")
    # Every call must succeed: a failed or timed-out query must never read as "nothing there".
    # Stop at the first failure: the region is reported as unchecked either way.
    local a=(aws --region "$region" --output text --cli-connect-timeout 10 --cli-read-timeout 30)
    "${a[@]}" ec2 describe-instances "${f[@]}" "Name=instance-state-name,Values=pending,running,shutting-down,stopping,stopped" \
        --query 'Reservations[].Instances[].[`instance`,InstanceId,State.Name,Tags[?Key==`RunId`]|[0].Value]' || return 1
    "${a[@]}" ec2 describe-volumes "${f[@]}" --query 'Volumes[].[`volume`,VolumeId,State,Tags[?Key==`RunId`]|[0].Value]' || return 1
    "${a[@]}" ec2 describe-vpcs "${f[@]}" --query 'Vpcs[].[`vpc`,VpcId,State,Tags[?Key==`RunId`]|[0].Value]' || return 1
    "${a[@]}" ec2 describe-subnets "${f[@]}" --query 'Subnets[].[`subnet`,SubnetId,State,Tags[?Key==`RunId`]|[0].Value]' || return 1
    "${a[@]}" ec2 describe-internet-gateways "${f[@]}" --query 'InternetGateways[].[`igw`,InternetGatewayId,`-`,Tags[?Key==`RunId`]|[0].Value]' || return 1
    "${a[@]}" ec2 describe-route-tables "${f[@]}" --query 'RouteTables[].[`route-table`,RouteTableId,`-`,Tags[?Key==`RunId`]|[0].Value]' || return 1
    "${a[@]}" ec2 describe-security-groups "${f[@]}" --query 'SecurityGroups[].[`security-group`,GroupId,`-`,Tags[?Key==`RunId`]|[0].Value]' || return 1
    "${a[@]}" ec2 describe-key-pairs "${f[@]}" --query 'KeyPairs[].[`key-pair`,KeyPairId,`-`,Tags[?Key==`RunId`]|[0].Value]' || return 1
    # Things this configuration never creates, but which would cost money if something did
    "${a[@]}" ec2 describe-addresses "${f[@]}" --query 'Addresses[].[`elastic-ip`,AllocationId,`-`,Tags[?Key==`RunId`]|[0].Value]' || return 1
    "${a[@]}" ec2 describe-nat-gateways --filter "Name=tag:Project,Values=$PROJECT_TAG" \
        --query 'NatGateways[?State!=`deleted`].[`nat-gateway`,NatGatewayId,State,Tags[?Key==`RunId`]|[0].Value]' || return 1
    return 0
}

cmd_check() {
    need_settings
    local regions=("$REGION") leftovers="" unchecked=() tmp r
    if $ALL_REGIONS; then
        mapfile -t regions < <(aws --region "$REGION" ec2 describe-regions --query 'Regions[].RegionName' --output text | tr '\t' '\n')
        [[ ${#regions[@]} -gt 0 ]] || die "could not list regions"
    fi
    tmp="$(mktemp -d)"
    for r in "${regions[@]}"; do   # in parallel: a slow region must not hold up the rest
        ( AWS_MAX_ATTEMPTS=3 list_tagged "$r" "${1:-}" > "$tmp/$r.out" 2> "$tmp/$r.err"; echo $? > "$tmp/$r.rc" ) &
    done
    wait
    for r in "${regions[@]}"; do
        [[ -s "$tmp/$r.out" ]] && leftovers+="$(sed "s/^/$r\t/" "$tmp/$r.out")"$'\n'
        [[ "$(cat "$tmp/$r.rc" 2>/dev/null)" == 0 ]] || unchecked+=("$r: $(tail -1 "$tmp/$r.err" 2>/dev/null)")
    done
    rm -rf "${tmp:?}"
    if [[ -n "$leftovers" ]]; then
        echo "Resources tagged Project=$PROJECT_TAG${1:+, RunId=$1}:"
        printf 'region\ttype\tid\tstate\trun\n%s' "$leftovers" | column -t -s $'\t'
    fi
    if [[ ${#unchecked[@]} -gt 0 ]]; then
        echo "Could NOT check (treat as unknown, not as clean):"
        printf '  %s\n' "${unchecked[@]}"
    fi
    [[ -z "$leftovers" && ${#unchecked[@]} -eq 0 ]] || return 1
    say "no resources tagged Project=$PROJECT_TAG${1:+, RunId=$1} in ${#regions[@]} region(s): ${regions[*]}"
}

build_binary() {
    local out="$1"
    if [[ -n "$BINARY" ]]; then
        cp "$BINARY" "$out"
    else
        say "building the static binary in an Ubuntu 24.04 container (clang 18)"
        docker run --rm -v "$ROOT":/src:ro -v "$(dirname "$out")":/out ubuntu:24.04 bash -c '
            set -e
            apt-get update -qq >/dev/null
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends clang llvm libbpf-dev \
                libelf-dev zlib1g-dev libzstd-dev linux-tools-generic make gcc libc6-dev pkg-config >/dev/null
            cp -R /src /tmp/src && cd /tmp/src
            make clean >/dev/null 2>&1 || true
            make static >/dev/null
            install -m 755 -o '"$(id -u)"' -g '"$(id -g)"' user/ebpf-fix-latency-tool-static /out/'"$(basename "$out")"
    fi
    [[ "$(file "$out")" == *"statically linked"* ]] || die "$out is not a static binary"
}

cmd_plan() {
    need_settings
    say "checking for leftovers before creating anything"
    cmd_check || die "leftovers exist, or a check failed (see above): resolve that before creating anything"

    RUN_ID="fixlat-$(date -u +%Y%m%d-%H%M%S)-$(od -An -N2 -tx1 /dev/urandom | tr -d ' \n')"
    local d="$WORK/$RUN_ID"
    mkdir -p "$WORK" && mkdir "$d" && mkdir "$d/results"
    cp -R "$HERE/terraform" "$d/tf"
    cp "$HERE/scenarios.json" "$d/scenarios.json"
    ssh-keygen -q -t ed25519 -N "" -C "$RUN_ID" -f "$d/id_ed25519" </dev/null
    build_binary "$d/ebpf-fix-latency-tool"

    [[ -n "$SSH_CIDR" ]] || SSH_CIDR="$(curl -fsS https://checkip.amazonaws.com | tr -d '[:space:]')/32"
    local owner expires
    owner="$(aws sts get-caller-identity --query Arn --output text | sed 's|.*/||')"
    expires="$(date -u -d "+$TTL minutes" +%Y-%m-%dT%H:%MZ)"
    cat > "$d/tf/terraform.tfvars" <<EOF
region           = "$REGION"
account_id       = "$ACCOUNT"
run_id           = "$RUN_ID"
owner            = "$owner"
ssh_public_key   = "$(cat "$d/id_ed25519.pub")"
ssh_cidr         = "$SSH_CIDR"
ttl_minutes      = $TTL
expires_at       = "$expires"
include_optional = $OPTIONAL
EOF
    printf 'REGION=%q\nACCOUNT=%q\n' "$REGION" "$ACCOUNT" > "$d/run.env"   # pinned for apply/test/destroy

    terraform -chdir="$d/tf" init -input=false >/dev/null
    terraform -chdir="$d/tf" plan -input=false -out=plan.out | tee "$d/plan.txt" >/dev/null
    terraform -chdir="$d/tf" show -json plan.out > "$d/plan.json"

    local n_instances
    n_instances="$(python3 - "$d/plan.json" <<'EOF'
import json, sys, collections
plan = json.load(open(sys.argv[1]))
changes = plan.get("resource_changes", [])
bad = [c["address"] for c in changes if c["change"]["actions"] not in (["create"], ["no-op"], ["read"])]
if bad:
    sys.exit("plan does more than create: " + ", ".join(bad))
created = [c for c in changes if c["change"]["actions"] == ["create"]]
counts = collections.Counter(c["type"] for c in created)
print("Resources to create:", file=sys.stderr)
for t, n in sorted(counts.items()):
    print(f"  {n:3d}  {t}", file=sys.stderr)
print("Instances:", file=sys.stderr)
for c in created:
    if c["type"] == "aws_instance":
        a = c["change"]["after"]
        print(f"  {c['index']:24s} {a['instance_type']:12s} {a['ami']}", file=sys.stderr)
print(counts.get("aws_instance", 0))
EOF
)"
    python3 - "$n_instances" "$PRICE" "$TTL" <<'EOF' >&2
import sys
n, price, ttl = int(sys.argv[1]), float(sys.argv[2]), int(sys.argv[3])
hourly = n * (price + 0.005 + 16 * 0.08 / 730)   # instance + public IPv4 + 16 GB gp3 root volume
print(f"Estimated cost: about ${hourly * 0.5:.2f} for a ~30 min run; at most ${hourly * ttl / 60:.2f} if nothing"
      f" destroys it and the {ttl} min self-termination fires.\n({n} instances x ${price}/h on-demand, plus public"
      f" IPv4 and EBS; set FIXLAT_PRICE_PER_HOUR for your region and instance type)")
EOF
    touch "$d/plan.ok"   # apply refuses a plan that did not get this far
    local alias
    alias="$(aws iam list-account-aliases --query 'AccountAliases[0]' --output text 2>/dev/null || true)"
    echo "Account: $ACCOUNT${alias:+ ($alias)}, region $REGION, as $owner"
    echo "Full plan: $d/plan.txt"
    echo "RUN_ID=$RUN_ID"
}

load_run() {
    local d; d="$(run_dir)"
    # shellcheck disable=SC1091
    source "$d/run.env"
    need_settings
}

cmd_apply() {
    load_run
    local d="$WORK/$RUN_ID"
    [[ -f "$d/tf/plan.out" && -f "$d/plan.ok" ]] || die "no reviewed plan for $RUN_ID"
    [[ -f "$d/applied" ]] && die "$RUN_ID was already applied"
    touch "$d/applied"   # from here on, this run must be destroyed (sweep finds it by this marker and its state)
    terraform -chdir="$d/tf" apply -input=false plan.out
    terraform -chdir="$d/tf" output -json hosts > "$d/hosts.json"
    python3 - "$d" <<'EOF'
import json, sys
d = sys.argv[1]
hosts = json.load(open(f"{d}/hosts.json"))
groups = {"servers": {}, "clients": {}}
for name, h in hosts.items():
    v = {"ansible_host": h["public_ip"], "ansible_user": h["ssh_user"], "private_ip": h["private_ip"],
         "target": h["target"], "expect": h["expect"], "kernel": h["kernel"]}
    if h["role"] == "client":
        v["server_private_ip"] = hosts[f"{h['target']}-server"]["private_ip"]
    groups[h["role"] + "s"][name] = v
inv = {"all": {"vars": {"ansible_ssh_private_key_file": f"{d}/id_ed25519",
                        "ansible_ssh_common_args": f"-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile={d}/known_hosts",
                        "results_dir": f"{d}/results", "binary": f"{d}/ebpf-fix-latency-tool",
                        "scenarios_file": f"{d}/scenarios.json"},
               "children": {g: {"hosts": h} for g, h in groups.items()}}}
json.dump(inv, open(f"{d}/inventory.json", "w"), indent=2)
EOF
    say "applied; inventory: $d/inventory.json"
}

cmd_test() {
    load_run
    local d="$WORK/$RUN_ID"
    [[ -f "$d/inventory.json" ]] || die "run $RUN_ID has no inventory (not applied?)"
    local rc=0 host id
    ANSIBLE_CONFIG="$HERE/ansible/ansible.cfg" ansible-playbook -i "$d/inventory.json" \
        -e "repo_root=$ROOT" -e "host_test=$HERE/host_test.py" "$HERE/ansible/playbook.yml" | tee "$d/ansible.log" || rc=$?
    # Hosts that produced no results: keep their serial console, it is gone once they are destroyed
    while read -r host id; do
        [[ -f "$d/results/$host.tar" ]] && continue
        aws_ ec2 get-console-output --latest --instance-id "$id" --query Output --output text \
            > "$d/results/$host.console.txt" 2>&1 || true
        echo "no results from $host: console saved to results/$host.console.txt"
    done < <(python3 -c 'import json,sys; [print(k, v["instance_id"]) for k, v in json.load(open(sys.argv[1])).items()]' "$d/hosts.json")
    return "$rc"
}

cmd_report() {
    load_run
    python3 "$HERE/summarize.py" "$WORK/$RUN_ID"
}

cmd_destroy() {
    load_run
    local d="$WORK/$RUN_ID"
    if [[ -f "$d/tf/terraform.tfstate" ]]; then
        say "destroying $RUN_ID"
        terraform -chdir="$d/tf" destroy -input=false -auto-approve
    fi
    say "verifying that nothing tagged RunId=$RUN_ID is left"
    local _
    for _ in 1 2 3 4 5 6; do   # instance and VPC deletion can take a moment to show
        if cmd_check "$RUN_ID" >/dev/null; then
            touch "$d/destroyed"
            say "nothing of $RUN_ID is left"
            return 0
        fi
        sleep 20
    done
    cmd_check "$RUN_ID" || true
    die "resources of $RUN_ID are still present (listed above)"
}

cmd_sweep() {
    need_settings
    local d found=false
    for d in "$WORK"/*/; do
        [[ -f "$d/applied" && ! -f "$d/destroyed" ]] || continue
        found=true
        RUN_ID="$(basename "$d")"
        ( cmd_destroy ) || echo "warning: could not fully destroy $RUN_ID" >&2
    done
    $found || say "no undestroyed runs with local state"
    cmd_check
}

# Delete one run's resources by tag, without Terraform state. Only resources tagged both
# Project=fixlat-awstest and RunId=RUN_ID are touched, in dependency order.
cmd_purge() {
    [[ -n "$RUN_ID" ]] || die "missing RUN_ID"
    [[ "$RUN_ID" =~ ^[a-z0-9-]{4,40}$ ]] || die "bad RUN_ID"
    need_settings
    if cmd_check "$RUN_ID"; then return 0; fi
    if ! $YES; then
        read -r -p "Delete everything listed above (RunId=$RUN_ID only)? Type the RUN_ID to continue: " ans
        [[ "$ans" == "$RUN_ID" ]] || { say "nothing deleted"; return 1; }
    fi
    local f=(--filters "Name=tag:Project,Values=$PROJECT_TAG" "Name=tag:RunId,Values=$RUN_ID")
    local id vpc a
    q() { aws_ --output text "$@" | tr '\t' '\n' | grep -v '^None$' | grep . || true; }
    local ids; ids="$(q ec2 describe-instances "${f[@]}" "Name=instance-state-name,Values=pending,running,stopping,stopped" --query 'Reservations[].Instances[].InstanceId')"
    if [[ -n "$ids" ]]; then
        # shellcheck disable=SC2086
        aws_ ec2 terminate-instances --instance-ids $ids >/dev/null
        # shellcheck disable=SC2086
        aws_ ec2 wait instance-terminated --instance-ids $ids
    fi
    for id in $(q ec2 describe-key-pairs "${f[@]}" --query 'KeyPairs[].KeyPairId'); do aws_ ec2 delete-key-pair --key-pair-id "$id"; done
    for id in $(q ec2 describe-volumes "${f[@]}" "Name=status,Values=available" --query 'Volumes[].VolumeId'); do aws_ ec2 delete-volume --volume-id "$id"; done
    for vpc in $(q ec2 describe-vpcs "${f[@]}" --query 'Vpcs[].VpcId'); do
        for id in $(q ec2 describe-security-groups "${f[@]}" "Name=vpc-id,Values=$vpc" --query 'SecurityGroups[?GroupName!=`default`].GroupId'); do
            # the group references itself; drop its rules first so it can be deleted
            aws_ ec2 revoke-security-group-ingress --group-id "$id" --ip-permissions \
                "$(aws_ ec2 describe-security-groups --group-ids "$id" --query 'SecurityGroups[0].IpPermissions' --output json)" >/dev/null 2>&1 || true
            aws_ ec2 delete-security-group --group-id "$id"
        done
        for id in $(q ec2 describe-subnets "${f[@]}" "Name=vpc-id,Values=$vpc" --query 'Subnets[].SubnetId'); do aws_ ec2 delete-subnet --subnet-id "$id"; done
        for id in $(q ec2 describe-route-tables "${f[@]}" "Name=vpc-id,Values=$vpc" --query 'RouteTables[].RouteTableId'); do
            for a in $(q ec2 describe-route-tables --route-table-ids "$id" --query 'RouteTables[0].Associations[?!Main].RouteTableAssociationId'); do
                aws_ ec2 disassociate-route-table --association-id "$a"
            done
            aws_ ec2 delete-route-table --route-table-id "$id"
        done
        for id in $(q ec2 describe-internet-gateways "${f[@]}" --query 'InternetGateways[].InternetGatewayId'); do
            aws_ ec2 detach-internet-gateway --internet-gateway-id "$id" --vpc-id "$vpc" || true
            aws_ ec2 delete-internet-gateway --internet-gateway-id "$id"
        done
        aws_ ec2 delete-vpc --vpc-id "$vpc"
    done
    cmd_check "$RUN_ID" || die "something of $RUN_ID is still present (listed above)"
    [[ -d "$WORK/$RUN_ID" ]] && touch "$WORK/$RUN_ID/destroyed"
    return 0
}

cmd_all() {
    need_settings
    local plan_out
    plan_out="$(cmd_plan)"
    echo "$plan_out"
    RUN_ID="$(sed -n 's/^RUN_ID=//p' <<<"$plan_out")"
    if ! $YES; then
        read -r -p "Create these resources? Type 'yes' to continue: " ans
        [[ "$ans" == "yes" ]] || { say "not applied; $WORK/$RUN_ID holds the plan"; exit 0; }
    fi
    # On any exit, destroy. Ctrl+C is ignored from then on (Terraform inherits that), so an impatient
    # second Ctrl+C cannot cut the destroy short.
    trap 'trap "" INT TERM; echo; say "destroying $RUN_ID on exit"; cmd_destroy' EXIT
    trap 'exit 130' INT TERM
    cmd_apply
    local rc=0
    cmd_test || rc=$?
    cmd_report || rc=$?
    exit "$rc"
}

case "$CMD" in
    check) cmd_check "$RUN_ID" ;;
    plan) cmd_plan ;;
    apply) cmd_apply ;;
    test) cmd_test ;;
    report) cmd_report ;;
    destroy) cmd_destroy ;;
    sweep) cmd_sweep ;;
    purge) cmd_purge ;;
    all) cmd_all ;;
    build) mkdir -p "$WORK"; o="$(realpath -m "${RUN_ID:-$WORK/ebpf-fix-latency-tool}")"; build_binary "$o"; file "$o" ;;
    *) sed -n '3,21p' "$0"; exit 1 ;;
esac
