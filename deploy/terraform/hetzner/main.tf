# Managed nodes on Hetzner Cloud. Set HCLOUD_TOKEN in the environment.
terraform {
  required_version = ">= 1.5"
  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "~> 1.48"
    }
  }
}

provider "hcloud" {}

variable "control_url" {
  type        = string
  description = "Node API of the control plane, https://host:7444"
}

variable "nodes" {
  description = "One entry per node; each needs its own single use join token."
  type = map(object({
    location   = string # fsn1, nbg1, hel1, ash, hil or sin
    join_token = string
  }))
}

variable "server_type" {
  type    = string
  default = "cx22"
}

variable "image" {
  type    = string
  default = "ghcr.io/davidocoutoinacio-hash/lbaas-node:latest"
}

variable "ssh_keys" {
  type    = list(string)
  default = []
}

resource "hcloud_firewall" "node" {
  name = "octohorse-node"
  dynamic "rule" {
    for_each = [["tcp", "80"], ["tcp", "443"], ["udp", "443"]]
    content {
      direction  = "in"
      protocol   = rule.value[0]
      port       = rule.value[1]
      source_ips = ["0.0.0.0/0", "::/0"]
    }
  }
}

resource "hcloud_server" "node" {
  for_each     = var.nodes
  name         = each.key
  location     = each.value.location
  server_type  = var.server_type
  image        = "ubuntu-24.04"
  ssh_keys     = var.ssh_keys
  firewall_ids = [hcloud_firewall.node.id]
  user_data    = <<-CLOUD
    #cloud-config
    packages: [docker.io]
    write_files:
      - path: /etc/octohorse.env
        permissions: "0600"
        content: |
          OCTOHORSE_CONTROL=${var.control_url}
          OCTOHORSE_JOIN_TOKEN=${each.value.join_token}
          OCTOHORSE_NODE_NAME=${each.key}
          OCTOHORSE_REGION=${each.value.location}
          OCTOHORSE_PROVIDER=hetzner
    runcmd:
      - docker run -d --name octohorse --restart unless-stopped --env-file /etc/octohorse.env --cap-drop ALL --security-opt no-new-privileges --sysctl net.ipv4.ip_unprivileged_port_start=0 -p 80:8080 -p 443:8443 -p 443:8443/udp -v octohorse:/var/lib/octohorse ${var.image}
  CLOUD
  lifecycle {
    ignore_changes = [user_data] # the join token is consumed on first boot
  }
}

output "addresses" {
  value = { for name, s in hcloud_server.node : name => s.ipv4_address }
}
