output "url" {
  description = "The server's own address. Route your app's /auth/* and /.well-known/* to it."
  value       = google_cloud_run_v2_service.madauth.uri
}

output "service_account" {
  description = "The server's identity."
  value       = google_service_account.madauth.email
}

output "database" {
  description = "The database instance's connection name, e.g. for the Cloud SQL Auth Proxy."
  value       = google_sql_database_instance.madauth.connection_name
}
