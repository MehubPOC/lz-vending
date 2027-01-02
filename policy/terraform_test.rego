package lz.terraform_test

import rego.v1

import data.lz.terraform

tags := {"managed_by": "lz-vending", "app": "inventory", "environment": "dev", "cost_centre": "CC-1001", "owner": "team@example.com", "request": "REQ1000012"}

rc(type, after) := {"address": sprintf("%s.x", [type]), "type": type, "mode": "managed", "change": {"actions": ["create"], "after": after}}

plan(rcs) := {"resource_changes": rcs}

good_env := object.union({"internal_load_balancer_enabled": true, "public_network_access": "Disabled"}, {"tags": tags})

good_app := {"tags": tags, "ingress": [{"allow_insecure_connections": false}], "template": [{"container": [{"image": "ghcr.io/o/a@sha256:abc"}]}]}

test_good_plan_passes if {
	count(terraform.deny) == 0 with input as plan([rc("azurerm_container_app_environment", good_env), rc("azurerm_container_app", good_app)])
}

test_missing_tag if {
	bad := object.union(object.remove(good_app, ["tags"]), {"tags": object.remove(tags, ["cost_centre"])})
	terraform.deny["LZ-TAG-01 azurerm_container_app.x: missing tag \"cost_centre\""] with input as plan([rc("azurerm_container_app", bad)])
}

test_public_environment if {
	bad := object.union(good_env, {"internal_load_balancer_enabled": false})
	some m in terraform.deny with input as plan([rc("azurerm_container_app_environment", bad)])
	startswith(m, "LZ-NET-02")
}

test_ssh_from_internet if {
	rule := {"direction": "Inbound", "access": "Allow", "source_address_prefix": "*", "destination_port_range": "22", "tags": tags}
	terraform.deny["LZ-NET-01 azurerm_network_security_rule.x: port 22 open to the internet"] with input as plan([rc("azurerm_network_security_rule", rule)])
}

test_rdp_in_nsg_ranges if {
	nsg := {"tags": tags, "security_rule": [{"direction": "Inbound", "access": "Allow", "source_address_prefix": "Internet", "destination_port_range": "", "destination_port_ranges": ["443", "3389"]}]}
	terraform.deny["LZ-NET-01 azurerm_network_security_group.x: port 3389 open to the internet"] with input as plan([rc("azurerm_network_security_group", nsg)])
}

test_deny_rule_is_fine if {
	nsg := {"tags": tags, "security_rule": [{"direction": "Inbound", "access": "Deny", "source_address_prefix": "*", "destination_port_ranges": ["22", "3389"]}]}
	count(terraform.deny) == 0 with input as plan([rc("azurerm_network_security_group", nsg)])
}

test_plain_http if {
	bad := object.union(good_app, {"ingress": [{"allow_insecure_connections": true}]})
	terraform.deny["LZ-NET-03 azurerm_container_app.x: ingress allows plain HTTP"] with input as plan([rc("azurerm_container_app", bad)])
}

test_public_ip if {
	terraform.deny["LZ-NET-04 azurerm_public_ip.x: public IP addresses are not allowed in a spoke"] with input as plan([rc("azurerm_public_ip", {"tags": tags})])
}

test_storage_with_keys if {
	sa := {"tags": tags, "shared_access_key_enabled": true, "allow_nested_items_to_be_public": false, "min_tls_version": "TLS1_2"}
	terraform.deny["LZ-DATA-01 azurerm_storage_account.x: shared key access must be off"] with input as plan([rc("azurerm_storage_account", sa)])
}

test_owner_grant if {
	terraform.deny["LZ-ID-01 azurerm_role_assignment.x: grants Owner"] with input as plan([rc("azurerm_role_assignment", {"role_definition_name": "Owner"})])
}

test_image_tag_not_digest if {
	bad := object.union(good_app, {"template": [{"container": [{"image": "ghcr.io/o/a:latest"}]}]})
	terraform.deny["LZ-SUP-01 azurerm_container_app.x: image ghcr.io/o/a:latest is not pinned by digest"] with input as plan([rc("azurerm_container_app", bad)])
}

test_deletes_are_ignored if {
	gone := {"address": "azurerm_public_ip.old", "type": "azurerm_public_ip", "mode": "managed", "change": {"actions": ["delete"], "after": null}}
	count(terraform.deny) == 0 with input as plan([gone])
}

test_region_outside_allowed_list if {
	bad := {"tags": tags, "location": "westus"}
	terraform.deny["LZ-LOC-01 azurerm_resource_group.x: region \"westus\" is not allowed"] with input as plan([rc("azurerm_resource_group", bad)])
}

test_allowed_region_passes if {
	ok := {"tags": tags, "location": "Australia East"}
	count(terraform.deny) == 0 with input as plan([rc("azurerm_resource_group", ok)])
}

test_environment_not_allowed if {
	bad := {"tags": object.union(tags, {"environment": "sandbox"})}
	terraform.deny["LZ-TAG-02 azurerm_resource_group.x: environment tag \"sandbox\" is not allowed"] with input as plan([rc("azurerm_resource_group", bad)])
}

test_environment_allowed if {
	ok := {"tags": tags}
	count(terraform.deny) == 0 with input as plan([rc("azurerm_resource_group", ok)])
}
