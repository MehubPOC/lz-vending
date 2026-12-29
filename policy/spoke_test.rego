# Tests shaped like a spoke plan from the azure-spoke module, with vending's own data.json:
# vending may grant Contributor on a spoke (the app deploy identity in Part G); an app repo may not.
package lz.terraform_spoke_test

import rego.v1

import data.lz.terraform

tags := {"managed_by": "lz-vending", "app": "inventory", "environment": "dev", "cost_centre": "CC-1001", "owner": "team@example.com", "request": "TICKET-001"}

rc(type, name, after) := {"address": sprintf("module.spoke.%s.%s", [type, name]), "type": type, "mode": "managed", "change": {"actions": ["create"], "after": after}}

spoke := {"resource_changes": [
	rc("azurerm_resource_group", "spoke", {"tags": tags}),
	rc("azurerm_virtual_network", "spoke", {"tags": tags}),
	rc("azurerm_network_security_group", "baseline", {"tags": tags, "security_rule": [{"direction": "Inbound", "access": "Deny", "source_address_prefix": "*", "destination_port_ranges": ["22", "3389"]}]}),
	rc("azurerm_virtual_network_peering", "spoke_to_hub", {}),
	rc("azurerm_consumption_budget_resource_group", "spoke", {"amount": 50}),
	rc("azurerm_role_assignment", "app", {"role_definition_name": "Contributor"}),
]}

test_spoke_plan_passes_with_vending_data if {
	count(terraform.deny) == 0 with input as spoke
}

test_request_without_managed_by_tag_is_denied if {
	bad := {"resource_changes": [rc("azurerm_resource_group", "spoke", {"tags": object.remove(tags, ["managed_by"])})]}
	terraform.deny["LZ-TAG-01 module.spoke.azurerm_resource_group.spoke: missing tag \"managed_by\""] with input as bad
}

test_an_edited_module_that_opens_ssh_is_denied if {
	bad := {"resource_changes": [rc("azurerm_network_security_group", "baseline", {"tags": tags, "security_rule": [{"direction": "Inbound", "access": "Allow", "source_address_prefix": "*", "destination_port_range": "22"}]})]}
	terraform.deny["LZ-NET-01 module.spoke.azurerm_network_security_group.baseline: port 22 open to the internet"] with input as bad
}

test_owner_still_denied_for_vending if {
	bad := {"resource_changes": [rc("azurerm_role_assignment", "x", {"role_definition_name": "Owner"})]}
	terraform.deny["LZ-ID-01 module.spoke.azurerm_role_assignment.x: grants Owner"] with input as bad
}
