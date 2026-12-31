terraform {
  # Write-only arguments, which keep the database password out of the state, need Terraform 1.11.
  required_version = ">= 1.11.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.12"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.7"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region

  # With your own sign-in (application default credentials), some APIs want to know which project's quota to use.
  user_project_override = true
  billing_project       = var.project_id
}
