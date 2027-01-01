variable "project_id" {
  description = "The Google Cloud project to deploy to."
  type        = string
}

variable "region" {
  description = "Where the service, the database and the secrets are. The same one as for scripts/bootstrap-secrets.sh."
  type        = string
  default     = "europe-west1"
}

variable "name" {
  description = "The name of the Cloud Run service, the database instance and the service account, and the prefix of the secrets' names."
  type        = string
  default     = "madauth"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.name))
    error_message = "6 to 30 lower-case letters, digits and hyphens, starting with a letter: the name of a service account allows no more."
  }

  validation {
    condition     = length("${var.project_id}:${var.region}:${var.name}") <= 71
    error_message = "The database's connection name, <project_id>:<region>:<name>, may have 71 characters at most: Cloud Run's socket path allows no more. Choose a shorter name."
  }
}

variable "image" {
  description = "The madAuth server's image with a pinned version, e.g. ghcr.io/inouiw/madauth-server:0.7.16. Cloud Run pulls public images from ghcr.io itself."
  type        = string

  validation {
    condition     = can(regex("(:[^:/@]+|@sha256:[0-9a-f]{64})$", var.image)) && !endswith(var.image, ":latest")
    error_message = "Pin a version, e.g. ghcr.io/inouiw/madauth-server:0.7.16 (see https://github.com/inouiw/madAuth/releases)."
  }
}

variable "issuer" {
  description = "MADAUTH_ISSUER: the public origin at which browsers reach the server, e.g. https://example.com."
  type        = string

  validation {
    condition     = can(regex("^(https://[^/]+|http://localhost(:[0-9]+)?)$", var.issuer))
    error_message = "An origin without a path or a slash at the end, e.g. https://example.com (or http://localhost:3000 to try it out)."
  }
}

variable "allowed_origins" {
  description = "ALLOWED_ORIGINS: the origins of your app(s). Default: the issuer."
  type        = list(string)
  default     = []
}

variable "webhook_url" {
  description = "WEBHOOK_URL: the receiver that sends the e-mails. Empty: no e-mails, so people sign in only through the providers an admin adds."
  type        = string
  default     = ""
}

variable "webhook_events" {
  description = "WEBHOOK_EVENTS: what the receiver handles. The default turns on e-mail & password sign-in."
  type        = list(string)
  default = [
    "email.send_verification",
    "email.send_password_reset",
    "email.send_already_registered",
    "email.send_password_reset_no_password",
  ]
}

variable "environment" {
  description = "More settings of the server, each under its own name, e.g. { INITIAL_ADMIN_EMAIL = \"you@example.com\" }. No secrets: they would be readable in the state and in the service's configuration."
  type        = map(string)
  default     = {}

  validation {
    condition     = length(setintersection(keys(var.environment), ["MADAUTH_SIGNING_KEY", "PGPASSWORD", "WEBHOOK_SECRET", "WEBHOOK_PREVIOUS_SECRET", "GOOGLE_CLIENT_SECRET", "GITHUB_CLIENT_SECRET", "VAULT_TOKEN"])) == 0
    error_message = "A secret belongs into Secret Manager, not here: use secret_environment."
  }
}

variable "secret_environment" {
  description = "Settings whose values are in Secret Manager, in this project: { WEBHOOK_SECRET = { secret = \"madauth-webhook-secret\", version = \"1\" } }."
  type = map(object({
    secret  = string
    version = string
  }))
  default = {}
}

variable "signing_key_version" {
  description = "The version of the secret <name>-signing-key (MADAUTH_SIGNING_KEY) that the server uses. Raise it after adding a version, to rotate the key."
  type        = string
  default     = "1"

  validation {
    condition     = can(regex("^[1-9][0-9]*$", var.signing_key_version))
    error_message = "A version number, not \"latest\": all instances must hold the same keys at every step of a rotation."
  }
}

variable "database_tier" {
  description = "The machine type of the database: db-f1-micro, db-g1-small, or db-custom-<vCPUs>-<MB of memory>."
  type        = string
  default     = "db-f1-micro"
}

variable "database_high_availability" {
  description = "A standby in a second zone, which takes over when the first fails. Doubles the price of the database."
  type        = bool
  default     = false
}

variable "database_password_version" {
  description = "Raise it to give the database user a new random password."
  type        = number
  default     = 1
}

variable "deletion_protection" {
  description = "Refuse to delete the database, with Terraform and in the console. Set it to false and apply before you tear the deployment down."
  type        = bool
  default     = true
}

variable "min_instances" {
  description = "Instances kept running. 0 costs nothing without traffic, but the first request after a pause waits for a start."
  type        = number
  default     = 0
}

variable "max_instances" {
  description = "The most instances at once. Each opens up to 10 database connections; db-f1-micro takes 25 in all, db-g1-small 50."
  type        = number
  default     = 2
}

variable "ingress" {
  description = "\"all\", or \"internal-and-cloud-load-balancing\" to accept requests only through a load balancer (and Cloud Armor) in front."
  type        = string
  default     = "all"

  validation {
    condition     = contains(["all", "internal-and-cloud-load-balancing"], var.ingress)
    error_message = "\"all\" or \"internal-and-cloud-load-balancing\"."
  }
}
