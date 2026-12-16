output "hosts" {
  description = "Per-host connection details, read by run.sh to build the Ansible inventory"
  value = {
    for name, h in local.hosts : name => {
      instance_id = aws_instance.host[name].id
      public_ip   = aws_instance.host[name].public_ip
      private_ip  = aws_instance.host[name].private_ip
      ssh_user    = h.ssh_user
      role        = h.role
      target      = h.target
      expect      = h.expect
      kernel      = h.kernel
    }
  }
}

output "vpc_id" {
  value = aws_vpc.test.id
}
