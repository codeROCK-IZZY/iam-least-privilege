# Least-privilege IAM policies from CloudTrail, with the trade-off measured

[![CI](https://github.com/codeROCK-IZZY/iam-least-privilege/actions/workflows/ci.yml/badge.svg)](https://github.com/codeROCK-IZZY/iam-least-privilege/actions/workflows/ci.yml)

Most service roles in a real AWS account have `s3:*` on `*`, because that's what made the deploy work on a Friday. Everyone agrees they should have only what they use. Nobody tightens them, because a policy that is too tight is an outage. This project generates the tight policy from CloudTrail, and before anyone applies it, it answers the question that decides whether you can: **how often would this policy have broken production?**

It does three things:

1. Reads CloudTrail records and works out the IAM permission each call actually needed. That isn't the event name; see [the quirks](#cloudtrail-is-not-iam).
2. Generates a policy under one of three strategies, from a chosen window of history.
3. Replays the *following* 30 days against it, counting legitimate calls it would have denied, permissions it removed, and attacks with stolen credentials it would have stopped.

A Terraform module deploys it as a weekly Lambda that writes **proposals** (policy plus diff) for review. It never changes a role by itself.

## Results

A simulated account: five service roles (an ingest Lambda, a weekly reporting job, a web app, a CI deploy role, a backup job) and 21,771 CloudTrail events over 90 days. Activity is daily, weekly, monthly, and every 45 days. Policies are generated from history ending on day 60 and judged on days 60 to 90. Each role is also hit with 14 things an attacker would try with its credentials: read finance exports, dump the users table, read the admin database secret, pass an admin role to a new function, schedule deletion of the data key, and so on.

| Policy | Legitimate calls denied over the next 30 days | Permission space granted | Attacks allowed (of 70) |
|---|---|---|---|
| Today's broad policies | 0% | 100% | **32** |
| Exact ARNs seen, 30 days of history | **14.5%** (1,036 calls) | 1.9% | 1 |
| Generalized, 5 days of history | 0.69% | 1.5% | 0 |
| Generalized, 14 days | 0.32% | 2.0% | 0 |
| **Generalized, 30 days** | **0%** | **2.3%** | **1** |
| Generalized + verb wildcards (`s3:Get*`), 30 days | 0% | 2.9% | 1 |
| Generalized, 30 days, event names taken literally | **6.1%** (437 calls) | 1.6% | 0 |

What it shows:

- **Exact policies don't survive tomorrow.** The ingest job reads a new S3 object every day, and an exact policy has never seen it. They also overflow IAM's 6,144-character policy limit: the 30-day exact policies reach 54,000 characters.
- **The history window must cover the slowest cycle.** With 14 days of history, the monthly archive upload, the monthly finance-key use and the 45-day key rotation all break later. With 5 days, so does the weekly backup. The module's `history_days` variable refuses anything under 14, and the README you're reading is the reason to use more.
- **Widening verbs buys nothing.** `s3:Get*` instead of `s3:GetObject` grants 26% more of the permission space and prevents no breakage the generalized policy didn't already prevent.
- **The remaining attack is the job itself.** The CI role can still update Lambda code, because deploying code is its job. Least privilege can't remove that. Limiting where code may come from (code signing) is the next control.

The generated policy for the web app, from 30 days of history:

```json
{"Statement": [
  {"Effect": "Allow", "Action": "dynamodb:PutItem",  "Resource": "arn:aws:dynamodb:eu-west-1:111122223333:table/orders"},
  {"Effect": "Allow", "Action": "dynamodb:Query",    "Resource": ["arn:aws:dynamodb:eu-west-1:111122223333:table/users",
                                                                    "arn:aws:dynamodb:eu-west-1:111122223333:table/users/index/*"]},
  {"Effect": "Allow", "Action": "s3:GetObject",      "Resource": "arn:aws:s3:::acme-curated/assets/*"},
  {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": "arn:aws:secretsmanager:eu-west-1:111122223333:secret:db-app-??????"},
  {"Effect": "Allow", "Action": "sqs:SendMessage",   "Resource": "arn:aws:sqs:eu-west-1:111122223333:notifications"}
]}
```

It previously had `dynamodb:*`, `s3:*`, `sqs:*` and every secret in the account. It can no longer `Scan` the users table (it only ever used `Query`), read the payment provider's secret, or touch any other bucket.

## CloudTrail is not IAM

A generator that turns event names straight into actions breaks 6.1% of calls in the table above. These are the differences it has to know about ([cloudtrail.py](src/leastpriv/cloudtrail.py)):

| CloudTrail says | IAM needs |
|---|---|
| `ListObjects`, `ListObjectsV2`, `HeadBucket` | `s3:ListBucket` on the bucket, not the objects |
| `HeadObject` | `s3:GetObject` (there is no `s3:HeadObject`) |
| `CreateMultipartUpload`, `UploadPart`, `CompleteMultipartUpload` | `s3:PutObject` |
| `CopyObject` | `s3:GetObject` on the source and `s3:PutObject` on the destination |
| `UpdateFunctionCode20150331v2` | `lambda:UpdateFunctionCode` (the API version is in the event name) |
| `Invoke` | `lambda:InvokeFunction` |
| `UpdateFunctionConfiguration` with a role | also `iam:PassRole` on that role: **PassRole is never logged as its own event** |
| `glue:GetTable` | the action on the catalog, the database and the table |
| a secret's ARN, `...:secret:db-app-Xy12Ab` | `secret:db-app-??????`, or the policy breaks when the secret is recreated |
| any call with `errorCode: AccessDenied` | nothing: it was never allowed, so it is not evidence of need |

## The deployed proposer

`infra/` is a Terraform module that adds the following:

- a Python 3.13 Lambda, run weekly by EventBridge Scheduler, reading the trail bucket;
- a KMS-encrypted, versioned, private proposals bucket with lifecycle expiry;
- an SNS topic for the weekly summary;
- a dead-letter queue and an alarm on failed runs.

The proposer's own role follows its own advice. It can list and read only the trail's log prefix, read inline policies of only the managed roles, write only under `proposals/`, and publish only to its topic. The Terraform tests fail if any of its actions has a wildcard, if any resource is `*`, or if it gains any IAM write action. Checkov: 64 passed, 0 failed, 6 skipped with written reasons.

```
cd infra && terraform init && terraform test     # 5 tests, mocked provider, nothing created
```

This repository is code only: nothing in it has been applied to a real AWS account.

## Running it

```
pip install -e ".[dev]"
leastpriv eval --gate                          # writes eval/reports/ (summary, results, policies)
leastpriv generate --records 2026/12/*/*.json.gz --role arn:aws:iam::123456789012:role/web-app
pytest                                         # mapping quirks, evaluation logic, soundness, Lambda handler on moto
```

## Limitations

- The account is simulated, so the percentages describe these five roles. The method and the quirks are general; the right window for your account depends on your slowest job.
- The evaluator covers identity policies: Allow, Deny, NotAction, NotResource and wildcards. It doesn't evaluate conditions, permission boundaries, SCPs or resource policies.
- The mapping covers S3, DynamoDB, SQS, KMS, Lambda, Secrets Manager, Athena, Glue, IAM and STS. Other services get `service:EventName` on `*`, which is right for many read-only APIs and wrong for some.
- CloudTrail doesn't log S3 object-level or Lambda invoke calls unless data events are enabled, and a policy can't be generated from calls that were never logged.
- AWS IAM Access Analyzer can generate policies from CloudTrail as a managed service. This project exists to show how, and to measure when the result is safe to apply. Access Analyzer doesn't tell you that.

## License

MIT
