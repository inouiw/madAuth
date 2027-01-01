#!/usr/bin/env bash
# Prepares a Google Cloud project for the template, once per deployment, before the first terraform apply:
#   scripts/bootstrap-secrets.sh <project-id> [region] [name]     (defaults: europe-west1, madauth)
# Use the same region and name as in terraform.tfvars. It turns on the APIs the template uses and creates the secret
# <name>-signing-key with madAuth's keys: an ES256 key, which signs the sessions, and an Ed25519 key, which signs the
# webhook calls. They are made here and not by Terraform, whose state would hold them in plain text. They go straight
# into Secret Manager: never printed, never in a file, never on a command line.
# Running it again keeps the keys that exist. Uses the gcloud CLI's current sign-in, and npx.
set -euo pipefail

project="${1:?Usage: scripts/bootstrap-secrets.sh <project-id> [region] [name]}"
region="${2:-europe-west1}"
name="${3:-madauth}"
secret="$name-signing-key"

echo "Turning on the APIs in ${project}…"
gcloud services enable --project "$project" \
  cloudresourcemanager.googleapis.com iam.googleapis.com run.googleapis.com \
  secretmanager.googleapis.com sqladmin.googleapis.com

# In a directory of its own: inside this repository, npx would take the checkout's @madauth/server, built or not.
# And @latest, or npx may take an old one from its cache.
workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT
madauth() {
  (cd "$workdir" && npx --yes @madauth/server@latest "$@")
}

# A filter, not `describe`, whose failure could also mean a missing permission. Errors only: without a secret in the
# project, gcloud warns that the filter's key is in no resource.
existing="$(gcloud secrets list --project "$project" --verbosity error --filter "name ~ /secrets/$secret\$" --format 'value(name)')"
if [[ -n "$existing" ]]; then
  echo "$secret exists, kept."
else
  # Each in a variable first, so that a failure stops the script instead of storing half a key set.
  signing="$(madauth generate-key)"
  webhook="$(madauth generate-key --ed25519)"
  printf '{"keys":[%s,%s]}' "$signing" "$webhook" |
    gcloud secrets create "$secret" --project "$project" \
      --replication-policy user-managed --locations "$region" --data-file -
fi
