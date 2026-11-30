# providers.tf — GCP observability Terraform root (Component C4, Decision D3: Terraform-first)
#
# Pins the google + google-beta providers and binds them to the live production
# project/region/zone for the AI Mesh Firewall (see requirements "Current State":
# project aisecshield-prod, org cyberultron.com, region asia-south1, zone asia-south1-c).
#
# Requirements: R19.1 (every observability resource as Terraform), R19.2 (reproducible IaC).

terraform {
  # Pinned to a reasonable recent Terraform line. The google provider 6.x series
  # requires Terraform >= 1.3; we require >= 1.5 for the stable `import` block and
  # for `terraform validate` behavior relied on by the R19.7 gate.
  required_version = ">= 1.5.0, < 2.0.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 6.0.0, < 7.0.0"
    }
    google-beta = {
      source  = "hashicorp/google-beta"
      version = ">= 6.0.0, < 7.0.0"
    }
  }
}

# Primary provider — used for GA resources (log buckets/sinks, log-based metrics,
# dashboards, alert policies, notification channels, uptime checks, IAM).
provider "google" {
  project = var.project_id
  region  = var.region
  zone    = var.zone
}

# Beta provider — used for resources that only exist (or expose required fields)
# in the google-beta provider, e.g. certain Cloud Monitoring SLO / synthetic
# constructs. Bound to the same project/region/zone.
provider "google-beta" {
  project = var.project_id
  region  = var.region
  zone    = var.zone
}
