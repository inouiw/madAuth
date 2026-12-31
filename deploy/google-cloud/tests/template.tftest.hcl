# terraform test: runs the template against mocked providers. No Google Cloud account, nothing is created.

mock_provider "google" {
  mock_resource "google_sql_database_instance" {
    defaults = {
      connection_name = "my-project:europe-west1:madauth"
    }
  }
  mock_resource "google_service_account" {
    defaults = {
      email  = "madauth@my-project.iam.gserviceaccount.com"
      member = "serviceAccount:madauth@my-project.iam.gserviceaccount.com"
    }
  }
}
mock_provider "random" {}

variables {
  project_id = "my-project"
  image      = "ghcr.io/inouiw/madauth-server:0.7.16"
  issuer     = "https://example.com"
}

run "defaults" {
  assert {
    condition     = local.environment.DATABASE_URL == "postgres://madauth@/madauth?host=/cloudsql/my-project:europe-west1:madauth"
    error_message = "The server connects through Cloud Run's socket, and the URL holds no password: ${local.environment.DATABASE_URL}"
  }
  assert {
    condition     = local.environment.ALLOWED_ORIGINS == "https://example.com" && !contains(keys(local.environment), "WEBHOOK_URL")
    error_message = "By default only the issuer may call the server, and there is no webhook."
  }
  assert {
    condition = { for e in google_cloud_run_v2_service.madauth.template[0].containers[0].env : e.name => e.value_source[0].secret_key_ref[0].secret if length(e.value_source) > 0 } == {
      MADAUTH_SIGNING_KEY = "madauth-signing-key"
      PGPASSWORD          = "madauth-database-password"
    }
    error_message = "The signing key and the database password come from Secret Manager."
  }
  assert {
    condition     = google_sql_user.madauth.password == null && google_secret_manager_secret_version.database_password.secret_data == null
    error_message = "The database password must not reach the state."
  }
  assert {
    condition     = google_sql_database_instance.madauth.deletion_protection && google_sql_database_instance.madauth.settings[0].deletion_protection_enabled && google_sql_database.madauth.deletion_policy == "PREVENT" && google_sql_user.madauth.deletion_policy == "PREVENT"
    error_message = "The database is protected from deletion, with its user."
  }
  assert {
    condition     = !google_cloud_run_v2_service.madauth.deletion_protection
    error_message = "A service whose first start failed must be replaceable by the next apply."
  }
  assert {
    condition     = google_sql_database_instance.madauth.settings[0].connector_enforcement == "REQUIRED" && length(google_sql_database_instance.madauth.settings[0].ip_configuration[0].authorized_networks) == 0
    error_message = "The database is reachable through Cloud SQL's connectors only."
  }
}

run "webhook_and_secrets" {
  variables {
    allowed_origins = ["https://app.example.com", "https://admin.example.com"]
    webhook_url     = "https://mailer.example.com/webhook"
    webhook_events  = ["email.send_verification", "email.send_password_reset"]
    environment     = { SESSION_TTL = "3600", CLIENT_IP_HEADER = "x-client-ip" }
    secret_environment = {
      WEBHOOK_SECRET          = { secret = "madauth-webhook-secret", version = "2" }
      WEBHOOK_PREVIOUS_SECRET = { secret = "madauth-webhook-secret", version = "1" }
    }
  }

  assert {
    condition = (
      local.environment.ALLOWED_ORIGINS == "https://app.example.com,https://admin.example.com" &&
      local.environment.WEBHOOK_EVENTS == "email.send_verification,email.send_password_reset" &&
      local.environment.SESSION_TTL == "3600" && local.environment.CLIENT_IP_HEADER == "x-client-ip"
    )
    error_message = "The lists are joined with commas, and environment adds to and overrides the template's settings."
  }
  assert {
    condition     = toset(keys(google_secret_manager_secret_iam_member.external)) == toset(["madauth-signing-key", "madauth-webhook-secret"])
    error_message = "The server may read each secret it is given, once."
  }
}

run "refuses_a_secret_in_environment" {
  command = plan
  variables {
    environment = { WEBHOOK_SECRET = "whsec_x" }
  }
  expect_failures = [var.environment]
}

run "without_deletion_protection" {
  variables {
    deletion_protection = false
  }
  assert {
    condition     = !google_sql_database_instance.madauth.deletion_protection && google_sql_database.madauth.deletion_policy == "ABANDON" && google_sql_user.madauth.deletion_policy == "ABANDON"
    error_message = "The database and its user go with the instance, not on their own."
  }
}

run "refuses_a_connection_name_too_long_for_the_socket" {
  command = plan
  variables {
    project_id = "a-project-id-of-28-character"
    name       = "a-name-of-thirty-characters-xx"
  }
  expect_failures = [var.name]
}

run "refuses_an_unpinned_image" {
  command = plan
  variables {
    image = "ghcr.io/inouiw/madauth-server"
  }
  expect_failures = [var.image]
}

run "refuses_an_issuer_with_a_path" {
  command = plan
  variables {
    issuer = "https://example.com/"
  }
  expect_failures = [var.issuer]
}

run "refuses_latest_as_the_signing_keys_version" {
  command = plan
  variables {
    signing_key_version = "latest"
  }
  expect_failures = [var.signing_key_version]
}
