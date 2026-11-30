# AWS Data Inventory

**Account:** 935951870001 (no account alias; member of an AWS Organization)
**Primary region surveyed:** ap-south-1
**Generated:** 2026-10-08
**Source:** live read-only AWS CLI calls (metadata only — no resource contents exported)

---

## Enterprise Apps questionnaire — AWS rows

| App | Sample Volume Indicator | Value |
|---|---|---|
| AWS Console | Months of logs retained; accounts | CloudWatch log retention 90–180 days on most groups (some no-expiry); 1 account (935951870001), part of an AWS Organization |
| AWS Cost Explorer | Months of logs retained; accounts | 1 account (935951870001) |
| AWS CodePipeline | Build runs; pipelines; months retained | 0 pipelines configured |
| AWS Lambda | Config files/manifests; environments; years covered | 0 functions |
| AWS EKS | Config files/manifests; environments; years covered | 0 clusters |
| AWS CloudWatch | Months of logs retained; dashboards; hosts | 2 dashboards; 20 log groups (retention: 13 at 180 days, 1 at 90 days, 1 at 30 days, 5 no-expiry); ~24 EC2 instances as hosts |
| AWS Route 53 | Months of logs retained; zones or rules | 3 hosted zones (bimasugam.ai, zeroshield.thedataera.com, zapisec.ai); no query-logging retention set |
| AWS Secrets Manager | Usually excluded — note that it exists | Exists — 1 secret |
| AWS API Gateway | Saved items; months covered | 0 APIs (no REST, no HTTP/WS) |
| AWS RDS / Aurora | Databases; tables; GB | 1 instance proxy-platform-postgres (PostgreSQL 15.17); 100 GB allocated. Table/row counts require a DB connection (not performed) |

---

## Data footprint (size summary)

### S3 — measured StandardStorage, ~2.5 GB total across 17 buckets

| Bucket | Size |
|---|---|
| pii-detectionandprevention-bucket | ~1,137 MB (1.06 GB) — PII, handle per data-protection policy |
| proxy-platform-config-935951870001 | ~937 MB (0.87 GB) — likely holds config/secrets |
| proxy-platform-logs-935951870001 | ~299 MB |
| devsecshield-storage | ~118 MB |
| complianceshield-assets | ~38 MB |
| proxy-platform-logs-cold-935951870001 | ~13 MB |
| proxy-platform-logs-warm-935951870001 | ~4.5 MB |
| aimeshfirewall | ~1.9 KB |
| amazon-sagemaker-...-4murrr6b8mfc01 | ~558 B |
| amazon-sagemaker-...-bfzkjxytojwrk1 | ~558 B |
| proxy-platform-backups-935951870001 | ~71 B |
| ai-mesh-tfstate-935951870001 | not reported (empty or non-standard storage class) |
| aiguardx-client-transfer | not reported |
| aimesh-m8a-dev-cache-935951870001 | not reported |
| proxy-platform-certs-935951870001 | not reported |
| proxy-platform-terraform-935951870001 | not reported |
| s3standardlogpart | not reported |

> Note: "not reported" means the CloudWatch BucketSizeBytes StandardStorage metric returned no datapoint — the bucket may be empty, hold objects in a different storage class, or not yet have published metrics. It does not necessarily mean zero.

### RDS
- proxy-platform-postgres: 100 GB allocated (provisioned). Actual used data is less; measuring used bytes requires a DB connection.

### CloudWatch Logs — exact
- 20 log groups, total storedBytes = 3,395,854,546 = 3.16 GB.
- Dominant: /ai-mesh-firewall/ec2/workers = 2.59 GB; gateway 283 MB; nginx 205 MB; control 172 MB; api-security/mongo 118 MB; RDSOSMetrics 18 MB; rest small.

### S3 — exact (all storage classes, object-level)
- Total = 2,544,428,312 bytes = 2.37 GB across ~124,320 objects.
- pii-detectionandprevention-bucket 1.059 GB (1 object); proxy-platform-config 767.6 MB (387); proxy-platform-logs 271.6 MB (105,068); aiguardx-client-transfer 157.2 MB (1); devsecshield-storage 88.4 MB (34); logs-cold 34.5 MB; complianceshield-assets 18.9 MB; logs-warm 4.0 MB; others KB; 5 buckets empty.

### Block storage, snapshots, images (ap-south-1; other regions empty)
- EBS volumes: 1,395 GiB (22 volumes). Largest: 200 (clickhouse), 150 (powerdns), 150 (aimeshfirewall).
- EBS snapshots: 8,785 GiB across 131 snapshots (provisioned/logical; incremental actual is less).
- AMIs: 122 (storage overlaps snapshots).
- ECR: ~385 GB across ~95 repos. Largest: guardrail-worker 86.6 GB, scan-worker 81.4 GB, ai-mesh-gateway 55.5 GB, ai-mesh-control 21 GB, dast-worker 19.1 GB.
- RDS: 100 GiB allocated (max 500); 14 RDS snapshots = 1,320 GiB.

### Overall — complete sum
| Source | Size |
|---|---|
| EBS volumes | ~1,395 GB |
| EBS snapshots | ~8,785 GB |
| RDS allocated + snapshots | ~1,420 GB |
| ECR images | ~385 GB |
| S3 (exact) | 2.37 GB |
| CloudWatch Logs (exact) | 3.16 GB |
| DynamoDB | negligible |
| **GRAND TOTAL** | **~11–12 TB provisioned/stored** |

Caveats: EBS/snapshot/RDS figures are provisioned/allocated (billing + full-export size), not bytes-written; snapshots are incremental so actual backing storage < logical; ECR layers shared across tags slightly over-count. S3 + CloudWatch are exact.

---

## Other AWS services present (not rows in the questionnaire — candidates for "Other")

- S3: 17 buckets (see above)
- DynamoDB: 2 tables (ai-mesh-tflock, terraform-locks) — Terraform state locks
- SageMaker / Athena / DataZone: 1 Studio domain (dzd-bhd98jw9gy7z29) + workgroup
- Bedrock: enabled (IAM user has Bedrock + Anthropic inference access; bedrock_model_usage dashboard)
- ACM: 1 certificate (proxy-platform, prod)
- GuardDuty: enabled (malware-scan log group present)
- EC2: 24 instances (5 running, 19 stopped)
- IAM: 12 users, ~50 roles

---

## Handling notes
- `pii-detectionandprevention-bucket` contains personal data — restrict access, confirm encryption + public-access-block, and treat any export as regulated.
- `proxy-platform-config` and Secrets Manager likely hold secrets — exclude from any data export.
- This report is metadata only. No bucket objects, database rows, or secret values were read or exported.
