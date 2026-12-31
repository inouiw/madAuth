# The madAuth server on Cloud Run, with its users in Cloud SQL for PostgreSQL and its secrets in Secret Manager.
# See README.md. scripts/bootstrap-secrets.sh runs first: it turns on the APIs and creates the signing key.

locals {
  signing_key_secret = "${var.name}-signing-key"
  # Where Cloud Run puts the socket of its connection to the database.
  socket_dir = "/cloudsql"

  data_deletion_policy = var.deletion_protection ? "PREVENT" : "ABANDON"

  webhook = var.webhook_url == "" ? {} : {
    WEBHOOK_URL    = var.webhook_url
    WEBHOOK_EVENTS = join(",", var.webhook_events)
  }

  environment = merge(
    {
      MADAUTH_ISSUER      = var.issuer
      MADAUTH_KEY_SERVICE = "local"
      ALLOWED_ORIGINS     = join(",", length(var.allowed_origins) > 0 ? var.allowed_origins : [var.issuer])
      # No password here: the Postgres driver takes it from PGPASSWORD.
      DATABASE_URL = "postgres://${google_sql_user.madauth.name}@/${google_sql_database.madauth.name}?host=${local.socket_dir}/${google_sql_database_instance.madauth.connection_name}"
      # Cloud Run appends the caller's address.
      CLIENT_IP_HEADER = "x-forwarded-for"
    },
    local.webhook,
    var.environment,
  )

  secret_environment = merge(
    {
      MADAUTH_SIGNING_KEY = { secret = local.signing_key_secret, version = var.signing_key_version }
      PGPASSWORD = {
        secret  = google_secret_manager_secret.database_password.secret_id
        version = google_secret_manager_secret_version.database_password.version
      }
    },
    var.secret_environment,
  )
}

# --- The server's identity: it may connect to this database and read its own secrets, and nothing else. ---

resource "google_service_account" "madauth" {
  account_id   = var.name
  display_name = "madAuth server (${var.name})"
}

# The roles don't refer to the database instance, so they are granted while it is created, minutes before the service
# starts: a new role takes a while to reach every part of Google Cloud.
resource "google_project_iam_member" "database_client" {
  project = var.project_id
  role    = "roles/cloudsql.client"
  member  = google_service_account.madauth.member

  condition {
    title      = "Only the database ${var.name}"
    expression = "resource.name == 'projects/${var.project_id}/instances/${var.name}' && resource.service == 'sqladmin.googleapis.com'"
  }
}

# The secrets that exist outside of this configuration: the signing key and those of secret_environment.
resource "google_secret_manager_secret_iam_member" "external" {
  for_each = toset(concat([local.signing_key_secret], [for s in values(var.secret_environment) : s.secret]))

  secret_id = each.value
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.madauth.member
}

resource "google_secret_manager_secret_iam_member" "database_password" {
  secret_id = google_secret_manager_secret.database_password.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.madauth.member
}

# --- The database. ---

resource "google_sql_database_instance" "madauth" {
  name                = var.name
  region              = var.region
  database_version    = "POSTGRES_17"
  deletion_protection = var.deletion_protection

  settings {
    # The default from Postgres 16 on is ENTERPRISE_PLUS, which has no small machines.
    edition                     = "ENTERPRISE"
    tier                        = var.database_tier
    availability_type           = var.database_high_availability ? "REGIONAL" : "ZONAL"
    disk_type                   = "PD_SSD"
    disk_autoresize             = true
    deletion_protection_enabled = var.deletion_protection

    # The instance has a public address, but nobody can connect to it directly: no network is authorized, and only
    # Cloud SQL's connectors are accepted, which check the caller's IAM role and encrypt the connection (mutual TLS).
    connector_enforcement = "REQUIRED"
    ip_configuration {
      ipv4_enabled = true
      ssl_mode     = "ENCRYPTED_ONLY"
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
      transaction_log_retention_days = 7
      backup_retention_settings {
        retained_backups = 7
      }
    }

    # One last backup when the instance is deleted, kept for 30 days.
    final_backup_config {
      enabled        = true
      retention_days = 30
    }
  }
}

# Never deleted on their own, but with the instance: deleting the database would drop every user, and Postgres refuses to
# drop a role that owns tables. While the protection is on, PREVENT stops a terraform destroy here, so that what the two
# need (the instance, the stored password) stays, and the next apply brings the rest back.
resource "google_sql_database" "madauth" {
  name            = "madauth"
  instance        = google_sql_database_instance.madauth.name
  deletion_policy = local.data_deletion_policy
}

resource "google_sql_user" "madauth" {
  name                = "madauth"
  instance            = google_sql_database_instance.madauth.name
  password_wo         = ephemeral.google_secret_manager_secret_version.database_password.secret_data
  password_wo_version = var.database_password_version
  deletion_policy     = local.data_deletion_policy
}

# --- The database password: random, only in Secret Manager. Ephemeral values and write-only arguments (*_wo) never
#     reach the state or a plan file. ---

ephemeral "random_password" "database" {
  length  = 40
  special = false
}

resource "google_secret_manager_secret" "database_password" {
  secret_id = "${var.name}-database-password"

  replication {
    user_managed {
      replicas {
        location = var.region
      }
    }
  }
}

resource "google_secret_manager_secret_version" "database_password" {
  secret                 = google_secret_manager_secret.database_password.id
  secret_data_wo         = ephemeral.random_password.database.result
  secret_data_wo_version = tostring(var.database_password_version)

  # The old version goes only after the service uses the new one.
  lifecycle {
    create_before_destroy = true
  }
}

# Read back, so that the database user gets the password that was stored: the random one is another in every run, also
# in the one that continues after a failed apply.
ephemeral "google_secret_manager_secret_version" "database_password" {
  secret  = google_secret_manager_secret.database_password.id
  version = google_secret_manager_secret_version.database_password.version
}

# --- The server. ---

resource "google_cloud_run_v2_service" "madauth" {
  name     = var.name
  location = var.region
  ingress  = var.ingress == "all" ? "INGRESS_TRAFFIC_ALL" : "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
  # Browsers call it, so there is no IAM check; madAuth checks the Origin of every request (ALLOWED_ORIGINS). Unlike a
  # role for allUsers, this also works where the organization only allows members of its own domain.
  invoker_iam_disabled = true
  # It holds no data. Protected, a service whose first start failed could not be replaced by the next apply.
  deletion_protection = false

  scaling {
    min_instance_count = var.min_instances
    max_instance_count = var.max_instances
  }

  template {
    service_account = google_service_account.madauth.email

    containers {
      image = var.image

      ports {
        container_port = 8080 # Cloud Run sets PORT to it.
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
        # Pay for the CPU only while a request is served, and get more of it for the start.
        cpu_idle          = true
        startup_cpu_boost = true
      }

      dynamic "env" {
        for_each = local.environment
        content {
          name  = env.key
          value = env.value
        }
      }

      dynamic "env" {
        for_each = local.secret_environment
        content {
          name = env.key
          value_source {
            secret_key_ref {
              secret  = env.value.secret
              version = env.value.version
            }
          }
        }
      }

      volume_mounts {
        name       = "cloudsql"
        mount_path = local.socket_dir
      }

      # The server listens only once it has reached the database and its tables are up to date.
      startup_probe {
        period_seconds    = 2
        timeout_seconds   = 1
        failure_threshold = 60
        http_get {
          path = "/health"
        }
      }
    }

    volumes {
      name = "cloudsql"
      cloud_sql_instance {
        instances = [google_sql_database_instance.madauth.connection_name]
      }
    }
  }

  depends_on = [
    google_project_iam_member.database_client,
    google_secret_manager_secret_iam_member.external,
    google_secret_manager_secret_iam_member.database_password,
  ]
}
