terraform {
  required_version = ">= 1.9"
  backend "azurerm" {} # filled in by the pipeline at init
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 5.0" }
  }
}

provider "azurerm" {
  features {}
  use_oidc            = true
  storage_use_azuread = true
}

# Request values: one file per spoke, requests/<name>.tfvars.json (by hand in Part B, by the portal in Part E)
variable "request" { type = string }
variable "name" { type = string }
variable "app_name" { type = string }
variable "environment" { type = string }
variable "region" { type = string }
variable "owner" { type = string }
variable "cost_centre" { type = string }
variable "cidr" { type = string }
variable "budget" {
  type = object({ amount = number, currency = string, thresholds = list(number), contacts = list(string) })
}
variable "tags" { type = map(string) }
variable "workload_repo" {
  type    = string
  default = null # set only when the spoke should host an app pipeline (Part G)
}

# Platform values: one JSON repository variable, exported as TF_VAR_platform by the pipeline.
# IDs only, no secrets, and never in request files (the repository may be public).
variable "platform" {
  type = object({
    azure = object({
      hub_vnet_id             = string
      hub_vnet_name           = string
      hub_resource_group_name = string
      subnet_newbits          = number
    })
  })
}

module "spoke" {
  source = "git::https://github.com/MehubPOC/lz-platform-modules.git//modules/azure-spoke?ref=408a06b1a955edb29c57bad008e939ff29897356" # v1.0.0: pin the commit (git rev-parse v1.0.0), not the movable tag

  request        = var.request
  name           = var.name
  app_name       = var.app_name
  environment    = var.environment
  region         = var.region
  owner          = var.owner
  cost_centre    = var.cost_centre
  cidr           = var.cidr
  budget         = var.budget
  tags           = var.tags
  workload_repo  = var.workload_repo
  subnet_newbits = var.platform.azure.subnet_newbits
  hub_vnet = {
    id                  = var.platform.azure.hub_vnet_id
    name                = var.platform.azure.hub_vnet_name
    resource_group_name = var.platform.azure.hub_resource_group_name
  }
}

output "spoke_id" { value = module.spoke.spoke_id }

# App platform outputs (empty strings when no workload repo), used in Part G.
output "workload_repo" { value = module.spoke.workload_repo }
output "azure_tenant_id" { value = module.spoke.azure_tenant_id }
output "azure_subscription_id" { value = module.spoke.azure_subscription_id }
output "deploy_client_id" { value = module.spoke.deploy_client_id }
output "plan_client_id" { value = module.spoke.plan_client_id }
output "tf_state_account" { value = module.spoke.tf_state_account }
output "tf_state_container" { value = module.spoke.tf_state_container }
output "app_spoke_json" { value = module.spoke.app_spoke_json }
