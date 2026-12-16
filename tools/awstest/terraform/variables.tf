variable "region" {
  description = "AWS region"
  type        = string
}

variable "account_id" {
  description = "The only AWS account this configuration may touch (provider refuses any other); run.sh pins it at plan time"
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be a 12-digit AWS account id."
  }
}

variable "run_id" {
  description = "Unique id of this test run; tagged on every resource and used in names"
  type        = string
  validation {
    condition     = can(regex("^[a-z0-9-]{4,40}$", var.run_id))
    error_message = "run_id: 4-40 chars of a-z, 0-9 and '-'."
  }
}

variable "owner" {
  description = "Who started the run (tag only)"
  type        = string
}

variable "ssh_public_key" {
  description = "Public half of the throwaway key generated for this run"
  type        = string
}

variable "ssh_cidr" {
  description = "The only source allowed to SSH in: the machine running the test, as a /32"
  type        = string
  validation {
    condition     = can(cidrnetmask(var.ssh_cidr)) && endswith(var.ssh_cidr, "/32")
    error_message = "ssh_cidr must be a single address (/32)."
  }
}

variable "ttl_minutes" {
  description = "Each instance powers itself off (and so terminates) this long after boot, even if nobody runs destroy"
  type        = number
  default     = 90
  validation {
    condition     = var.ttl_minutes >= 20 && var.ttl_minutes <= 240
    error_message = "ttl_minutes must be between 20 and 240."
  }
}

variable "instance_type" {
  description = "EC2 instance type for all hosts (x86_64: the tool is built for x86 only)"
  type        = string
  default     = "c7i.large"
}

variable "max_instances" {
  description = "Hard cap on the number of instances one run may create (7 by default, 11 with include_optional)"
  type        = number
  default     = 12
}

variable "include_optional" {
  description = "Also test the optional targets (Ubuntu 26.04, Debian 13)"
  type        = bool
  default     = false
}

# Every OS under test. ami_ssm is the public SSM parameter that resolves to the vendor's current AMI;
# ami_name/ami_owner select one fixed image instead. kernel, if set, is the kernel version prefix the
# host must boot (checked before testing; nothing is installed to get it).
# expect = "pass": two hosts (server with the tool, client), full test.
# expect = "unsupported": one host, checks that the tool refuses the kernel with a clear error.
variable "targets" {
  type = map(object({
    ami_ssm   = optional(string, "")
    ami_name  = optional(string, "")
    ami_owner = optional(string, "")
    ssh_user  = string
    expect    = string
    kernel    = optional(string, "")
  }))
  validation {
    condition     = alltrue([for t in var.targets : (t.ami_ssm != "") != (t.ami_name != "" && t.ami_owner != "")])
    error_message = "Each target needs either ami_ssm, or ami_name and ami_owner."
  }
  default = {
    al2023-k612 = {
      ami_ssm  = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.12-x86_64"
      ssh_user = "ec2-user"
      expect   = "pass"
      kernel   = "6.12"
    }
    al2023-k61 = {
      ami_ssm  = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.1-x86_64"
      ssh_user = "ec2-user"
      expect   = "unsupported"
      kernel   = "6.1"
    }
    ubuntu2404 = {
      ami_ssm  = "/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"
      ssh_user = "ubuntu"
      expect   = "pass"
    }
    # The kernel floor: the last Canonical build before 24.04.2 still boots the 6.8 AWS kernel
    ubuntu2404-k68 = {
      ami_name  = "ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-20241218"
      ami_owner = "099720109477" # Canonical
      ssh_user  = "ubuntu"
      expect    = "pass"
      kernel    = "6.8"
    }
  }
}

variable "optional_targets" {
  type = map(object({
    ami_ssm   = optional(string, "")
    ami_name  = optional(string, "")
    ami_owner = optional(string, "")
    ssh_user  = string
    expect    = string
    kernel    = optional(string, "")
  }))
  validation {
    condition     = alltrue([for t in var.optional_targets : (t.ami_ssm != "") != (t.ami_name != "" && t.ami_owner != "")])
    error_message = "Each target needs either ami_ssm, or ami_name and ami_owner."
  }
  default = {
    ubuntu2604 = {
      ami_ssm  = "/aws/service/canonical/ubuntu/server/26.04/stable/current/amd64/hvm/ebs-gp3/ami-id"
      ssh_user = "ubuntu"
      expect   = "pass"
    }
    debian13 = {
      ami_ssm  = "/aws/service/debian/release/13/latest/amd64"
      ssh_user = "admin"
      expect   = "pass"
    }
  }
}
