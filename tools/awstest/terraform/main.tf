# End-to-end test hosts for ebpf-fix-latency-tool.
#
# Everything this creates (all tagged Project=fixlat-awstest, RunId=<run_id>):
#   1 VPC, 1 subnet, 1 internet gateway, 1 route table (+ association), 1 security group,
#   1 key pair, and per target: a server instance, plus a client instance when expect = "pass".
# Nothing else: no NAT gateway, Elastic IP, load balancer, IAM role or extra EBS volume. Once the
# instances are gone (destroy, or their own TTL power-off), whatever is left costs nothing.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

# Credentials come from the environment (AWS_PROFILE, AWS_ACCESS_KEY_ID, ...)
provider "aws" {
  region              = var.region
  allowed_account_ids = [var.account_id] # refuse to touch any other account

  default_tags {
    tags = local.tags
  }
}

variable "expires_at" {
  description = "When the instances power themselves off (tag only; set by run.sh)"
  type        = string
}

locals {
  tags = {
    Project   = "fixlat-awstest"
    RunId     = var.run_id
    Owner     = var.owner
    ExpiresAt = var.expires_at
  }

  targets = var.include_optional ? merge(var.targets, var.optional_targets) : var.targets

  # One server per target (runs the tool), one client per target that is expected to pass
  hosts = merge(
    { for t, v in local.targets : "${t}-server" => merge(v, { target = t, role = "server" }) },
    { for t, v in local.targets : "${t}-client" => merge(v, { target = t, role = "client" }) if v.expect == "pass" },
  )
}

# AMIs: the vendor's current one from its public SSM parameter (Amazon, Canonical, Debian), or a fixed
# image by name and owner when a target needs a specific kernel
data "aws_ssm_parameter" "ami" {
  for_each = { for t, v in local.targets : t => v if v.ami_ssm != "" }
  name     = each.value.ami_ssm
}

data "aws_ami" "named" {
  for_each           = { for t, v in local.targets : t => v if v.ami_name != "" }
  owners             = [each.value.ami_owner]
  include_deprecated = true # deprecated images can still be launched; old kernels live in old images
  filter {
    name   = "name"
    values = [each.value.ami_name]
  }
}

# An availability zone that actually offers the instance type
data "aws_ec2_instance_type_offerings" "az" {
  location_type = "availability-zone"
  filter {
    name   = "instance-type"
    values = [var.instance_type]
  }
}

resource "aws_vpc" "test" {
  cidr_block           = "10.77.0.0/16"
  enable_dns_hostnames = true
  tags                 = { Name = "fixlat-${var.run_id}" }

  lifecycle {
    precondition {
      condition     = length(local.hosts) <= var.max_instances
      error_message = "This run would create ${length(local.hosts)} instances, more than max_instances (${var.max_instances})."
    }
    precondition {
      condition     = length(data.aws_ec2_instance_type_offerings.az.locations) > 0
      error_message = "${var.instance_type} is not offered in any availability zone of ${var.region}."
    }
  }
}

resource "aws_internet_gateway" "test" {
  vpc_id = aws_vpc.test.id
  tags   = { Name = "fixlat-${var.run_id}" }
}

resource "aws_subnet" "test" {
  vpc_id                  = aws_vpc.test.id
  cidr_block              = "10.77.1.0/24"
  availability_zone       = sort(data.aws_ec2_instance_type_offerings.az.locations)[0]
  map_public_ip_on_launch = true # SSH from the runner; public IPv4 is billed only while an instance runs
  tags                    = { Name = "fixlat-${var.run_id}" }
}

resource "aws_route_table" "test" {
  vpc_id = aws_vpc.test.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.test.id
  }
  tags = { Name = "fixlat-${var.run_id}" }
}

resource "aws_route_table_association" "test" {
  subnet_id      = aws_subnet.test.id
  route_table_id = aws_route_table.test.id
}

resource "aws_security_group" "test" {
  name        = "fixlat-${var.run_id}"
  description = "fixlat e2e test: SSH from the runner only, any traffic between test hosts"
  vpc_id      = aws_vpc.test.id
  tags        = { Name = "fixlat-${var.run_id}" }

  ingress {
    description = "SSH from the machine running the test"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.ssh_cidr]
  }
  ingress {
    description = "Test traffic between the hosts of this run"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    self        = true
  }
  egress {
    description = "Package installs (kernel pin) and replies"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_key_pair" "test" {
  key_name   = "fixlat-${var.run_id}"
  public_key = var.ssh_public_key
}

resource "aws_instance" "host" {
  for_each = local.hosts

  ami                    = each.value.ami_name != "" ? data.aws_ami.named[each.value.target].id : nonsensitive(data.aws_ssm_parameter.ami[each.value.target].value)
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.test.id
  vpc_security_group_ids = [aws_security_group.test.id]
  key_name               = aws_key_pair.test.key_name

  # Power-off from inside (the TTL dead-man switch below) terminates the instance and its volume
  instance_initiated_shutdown_behavior = "terminate"
  user_data                            = templatefile("${path.module}/deadman.sh.tftpl", { ttl_minutes = var.ttl_minutes })

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 16
    encrypted             = true
    delete_on_termination = true
    tags                  = merge(local.tags, { Name = "fixlat-${var.run_id}-${each.key}" })
  }

  metadata_options {
    http_tokens = "required"
  }

  tags = {
    Name   = "fixlat-${var.run_id}-${each.key}"
    Target = each.value.target
    Role   = each.value.role
  }
}
