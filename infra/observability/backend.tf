# backend.tf — remote GCS state backend (Component C4)
#
# State is kept in a shared GCS bucket (not local) so the observability stack is
# re-appliable from any operator workstation / CI runner and so concurrent applies
# are serialized by GCS object locking. Requirements: R19.2 (shared, re-appliable
# state), R19.1 (no local-only / console-only state).
#
# OPERATOR PREREQUISITE (not created by this Terraform root):
#   The GCS state bucket MUST pre-exist before `terraform init`. A backend cannot
#   bootstrap the bucket that stores its own state, so creating/locking down the
#   bucket is an operator action done once, out-of-band. Recommended bucket setup:
#     gcloud storage buckets create gs://<STATE_BUCKET> \
#       --project=aisecshield-prod \
#       --location=asia-south1 \
#       --uniform-bucket-level-access
#     gcloud storage buckets update gs://<STATE_BUCKET> --versioning   # keep state history
#   Grant the applying principal roles/storage.objectAdmin on that bucket only.
#
# NOTE ON THE BUCKET NAME:
#   The GCS backend block does NOT accept variables/interpolation — it must be a
#   literal or supplied at init time. Leave the `bucket` line below commented and
#   pass it via a partial-backend-config at init so the name stays out of VCS when
#   it is environment-specific:
#     terraform init \
#       -backend-config="bucket=<STATE_BUCKET>" \
#       -backend-config="prefix=infra/observability"
#   Alternatively, uncomment and hard-code `bucket` here once the name is confirmed.

terraform {
  backend "gcs" {
    # bucket = "<STATE_BUCKET>"      # operator-supplied (pre-existing bucket) — see note above
    prefix = "infra/observability"
  }
}
