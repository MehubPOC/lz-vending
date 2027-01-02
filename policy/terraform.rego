# Per-engine policy for Terraform plans (conftest test plan.json --namespace lz.terraform).
# Control IDs match the landing zone control catalogue, so other engines' tools (PSRule, Guard,
# Policy Controller) report the same IDs for the same risk. Values live in data.json, not here.
package lz.terraform

import rego.v1

changes contains rc if {
	some rc in input.resource_changes
	rc.mode == "managed"
	some action in rc.change.actions
	action in {"create", "update"}
}

after(rc) := object.get(rc.change, "after", {})

internet := {"*", "0.0.0.0/0", "::/0", "internet", "any"}

# LZ-TAG-01: every taggable resource carries the platform's chargeback tags
deny contains sprintf("LZ-TAG-01 %s: missing tag %q", [rc.address, t]) if {
	some rc in changes
	"tags" in object.keys(after(rc))
	some t in data.lz.required_tags
	not after(rc).tags[t]
}

# LZ-NET-01: no SSH or RDP open to the internet
deny contains sprintf("LZ-NET-01 %s: port %s open to the internet", [rc.address, port]) if {
	some rc in changes
	some rule in nsg_rules(rc)
	lower(rule.direction) == "inbound"
	lower(rule.access) == "allow"
	lower(object.get(rule, "source_address_prefix", "")) in internet
	some port in rule_ports(rule)
	port in {"22", "3389", "*"}
}

nsg_rules(rc) := [after(rc)] if rc.type == "azurerm_network_security_rule"

nsg_rules(rc) := object.get(after(rc), "security_rule", []) if rc.type == "azurerm_network_security_group"

rule_ports(rule) := {p | some p in array.concat(
	[object.get(rule, "destination_port_range", "")],
	object.get(rule, "destination_port_ranges", []),
)}

# LZ-NET-02: app environments are internal, with public access off
deny contains sprintf("LZ-NET-02 %s: Container Apps environment must be internal with public access disabled", [rc.address]) if {
	some rc in changes
	rc.type == "azurerm_container_app_environment"
	not is_internal(after(rc))
}

is_internal(a) if {
	a.internal_load_balancer_enabled == true
	a.public_network_access == "Disabled"
}

# LZ-NET-03: HTTPS only
deny contains sprintf("LZ-NET-03 %s: ingress allows plain HTTP", [rc.address]) if {
	some rc in changes
	rc.type == "azurerm_container_app"
	some ing in object.get(after(rc), "ingress", [])
	ing.allow_insecure_connections == true
}

# LZ-NET-04: no public IP addresses in a spoke
deny contains sprintf("LZ-NET-04 %s: public IP addresses are not allowed in a spoke", [rc.address]) if {
	some rc in changes
	rc.type in {"azurerm_public_ip", "azurerm_public_ip_prefix"}
}

# LZ-DATA-01: storage is Entra-only, private to the account, TLS 1.2+
deny contains sprintf("LZ-DATA-01 %s: %s", [rc.address, why]) if {
	some rc in changes
	rc.type == "azurerm_storage_account"
	some why in storage_problems(after(rc))
}

storage_problems(a) := {why |
	some check in [
		[object.get(a, "shared_access_key_enabled", true) != false, "shared key access must be off"],
		[object.get(a, "allow_nested_items_to_be_public", true) != false, "blobs must not be made public"],
		[object.get(a, "min_tls_version", "") != "TLS1_2", "minimum TLS must be 1.2"],
	]
	check[0]
	why := check[1]
}

# LZ-ID-01: no privileged role grants from an app pipeline
deny contains sprintf("LZ-ID-01 %s: grants %s", [rc.address, role]) if {
	some rc in changes
	rc.type == "azurerm_role_assignment"
	role := object.get(after(rc), "role_definition_name", "")
	role in data.lz.privileged_roles
}

# LZ-SUP-01: images are pinned by digest, so what was scanned and signed is what runs
deny contains sprintf("LZ-SUP-01 %s: image %s is not pinned by digest", [rc.address, image]) if {
	some rc in changes
	rc.type in {"azurerm_container_app", "azurerm_container_app_job"}
	some tpl in object.get(after(rc), "template", [])
	some c in object.get(tpl, "container", [])
	image := object.get(c, "image", "")
	not contains(image, "@sha256:")
}

# LZ-LOC-01: resources only in approved regions (data residency)
deny contains sprintf("LZ-LOC-01 %s: region %q is not allowed", [rc.address, loc]) if {
	some rc in changes
	loc := replace(lower(object.get(after(rc), "location", "")), " ", "")
	loc != ""
	not loc in data.lz.allowed_regions
}

# LZ-TAG-02: the environment tag must be one of the approved values
deny contains sprintf("LZ-TAG-02 %s: environment tag %q is not allowed", [rc.address, env]) if {
	some rc in changes
	env := object.get(object.get(after(rc), "tags", {}), "environment", "")
	env != ""
	not env in data.lz.allowed_environments
}
