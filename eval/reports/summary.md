# Evaluation

21,771 CloudTrail events over 90 days, five roles. Policies generated from a window ending on day 60, judged on the next 30 days.

| Policy | Next 30 days' calls denied | Permission space granted (vs today) | Attacks allowed | Largest policy (chars, limit 6,144) |
|---|---|---|---|---|
| today's broad policies | 0.00% (0 of 7,135) | 100.0% | 32 / 70 | 252 |
| exact, 5 days | 16.82% (1,200 of 7,135) | 1.1% | 0 / 70 | 8,728 |
| exact, 14 days | 15.81% (1,128 of 7,135) | 1.7% | 0 / 70 | 25,777 |
| exact, 30 days | 14.52% (1,036 of 7,135) | 1.9% | 1 / 70 | 53,979 |
| exact, 60 days | 13.52% (965 of 7,135) | 1.9% | 1 / 70 | 108,023 |
| generalized, 5 days | 0.69% (49 of 7,135) | 1.5% | 0 / 70 | 719 |
| generalized, 14 days | 0.32% (23 of 7,135) | 2.0% | 0 / 70 | 719 |
| generalized, 30 days | 0.00% (0 of 7,135) | 2.3% | 1 / 70 | 809 |
| generalized, 60 days | 0.00% (0 of 7,135) | 2.3% | 1 / 70 | 809 |
| generalized+verbs, 5 days | 0.69% (49 of 7,135) | 1.9% | 0 / 70 | 695 |
| generalized+verbs, 14 days | 0.32% (23 of 7,135) | 2.5% | 0 / 70 | 695 |
| generalized+verbs, 30 days | 0.00% (0 of 7,135) | 2.9% | 1 / 70 | 782 |
| generalized+verbs, 60 days | 0.00% (0 of 7,135) | 2.9% | 1 / 70 | 782 |
| generalized, 30 days, event names taken literally | 6.12% (437 of 7,135) | 1.6% | 0 / 70 | 720 |

## Attacks the chosen policies (generalized, 30 days) still allow

- ingest-lambda: none
- reporting-job: none
- web-app: none
- ci-deploy: backdoor a function
- ops-backup: none

## What breaks

- exact, 5 days: ci-deploy: lambda:UpdateFunctionCode; ci-deploy: lambda:UpdateFunctionConfiguration; ci-deploy: s3:PutObject; ingest-lambda: s3:GetObject; ingest-lambda: sqs:SendMessage; ops-backup: dynamodb:CreateBackup ...
- exact, 14 days: ci-deploy: lambda:UpdateFunctionCode; ci-deploy: lambda:UpdateFunctionConfiguration; ci-deploy: s3:PutObject; ingest-lambda: s3:GetObject; ops-backup: kms:RotateKeyOnDemand; reporting-job: kms:GenerateDataKey ...
- exact, 30 days: ci-deploy: s3:PutObject; ingest-lambda: s3:GetObject; reporting-job: s3:GetObject; reporting-job: s3:PutObject; web-app: s3:GetObject
- exact, 60 days: ci-deploy: s3:PutObject; ingest-lambda: s3:GetObject; reporting-job: s3:GetObject; reporting-job: s3:PutObject; web-app: s3:GetObject
- generalized, 5 days: ci-deploy: lambda:UpdateFunctionCode; ci-deploy: lambda:UpdateFunctionConfiguration; ingest-lambda: sqs:SendMessage; ops-backup: dynamodb:CreateBackup; ops-backup: dynamodb:ListBackups; ops-backup: kms:RotateKeyOnDemand ...
- generalized, 14 days: ci-deploy: lambda:UpdateFunctionCode; ci-deploy: lambda:UpdateFunctionConfiguration; ops-backup: kms:RotateKeyOnDemand; reporting-job: kms:GenerateDataKey; reporting-job: s3:PutObject
- generalized+verbs, 5 days: ci-deploy: lambda:UpdateFunctionCode; ci-deploy: lambda:UpdateFunctionConfiguration; ingest-lambda: sqs:SendMessage; ops-backup: dynamodb:CreateBackup; ops-backup: dynamodb:ListBackups; ops-backup: kms:RotateKeyOnDemand ...
- generalized+verbs, 14 days: ci-deploy: lambda:UpdateFunctionCode; ci-deploy: lambda:UpdateFunctionConfiguration; ops-backup: kms:RotateKeyOnDemand; reporting-job: kms:GenerateDataKey; reporting-job: s3:PutObject
- generalized, 30 days, event names taken literally: ci-deploy: iam:PassRole; ci-deploy: lambda:UpdateFunctionCode; ci-deploy: lambda:UpdateFunctionConfiguration; ingest-lambda: s3:ListBucket; reporting-job: glue:GetTable; web-app: s3:GetObject
