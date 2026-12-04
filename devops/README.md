# DevOps: running the clinic on AWS

This folder puts the clinic app on AWS. One EC2 server runs the same two containers we use locally (web + postgres). GitHub Actions builds the image and deploys it on every push to `main`.

The app is meant to leak, but the cloud around it is locked down. That contrast matters for the report: the vulnerabilities belong to the app, not to the hosting.

## How it fits together

```
 git push (main)
      |
      v
 GitHub Actions ──(OIDC, no keys)──> AWS
      |  build image                   |
      |  push ──────────────────────> ECR (image registry, scanned on push)
      |  "deploy please" ──SSM────────> EC2 t3.small
                                        |  reads secrets from SSM Parameter Store (KMS-encrypted)
                                        |  pulls image from ECR
                                        |  docker compose up  (web :80, postgres internal only)
                                        |
                                        +--> CloudWatch Logs  (container output)
 Team browsers ──HTTP :80 / :443──>     +--> VPC Flow Logs    (who connected, which port)
 (only IPs on the allow list)           CloudTrail            (every AWS action, incl. reading secrets)
```

One way to picture it: the EC2 server is the clinic building. The security group is the guard at the door with a guest list (your IPs only). SSM Parameter Store is the locked drug cabinet, and CloudTrail is the logbook beside it that records every time someone opens it. GitHub Actions never gets a copy of the key. It gets a visitor badge (an OIDC token) that expires within the hour.

## What each AWS service does here

| Service | Job in this project | Privacy point for the report |
|---|---|---|
| EC2 (t3.small, Amazon Linux 2023) | Runs docker compose | Disk encrypted with KMS; IMDSv2 with hop limit 1, so a hacked container can't steal AWS credentials |
| Security group | Firewall | Only the team's IPs. No port 22 |
| SSM Session Manager | Shell access instead of SSH | No SSH keys to leak, and sessions are logged |
| SSM Parameter Store + KMS | DB password, session secret | Secrets kept out of git and the image; every read shows up in CloudTrail |
| ECR | Stores the Docker images | Scanned for known CVEs on every push; encrypted |
| CloudWatch Logs | Container logs | 7-day retention, because logs can hold patient data (data minimisation) |
| VPC Flow Logs | Network metadata | Shows plaintext HTTP (:80) vs HTTPS (:443) traffic before and after hardening |
| CloudTrail | Audit log of the AWS account | Log file validation makes tampering detectable |
| SNS + CloudWatch alarms | Email if the server dies or CPU spikes | Early sign of compromise (e.g. a crypto miner) |
| AWS Budgets | Email at 80% of $10/month | Keeps the student bill safe |
| GuardDuty (optional) | Threat detection | Off by default; turn on for the 30-day trial during the demo week |

## One-time setup

You need: an AWS account, the [AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) logged in as an admin user (`aws configure`), and [Terraform](https://developer.hashicorp.com/terraform/install) 1.6 or newer.

1. **Fill in your settings**
   ```bash
   cd devops/terraform
   cp terraform.tfvars.example terraform.tfvars
   # put your team's public IPs (x.x.x.x/32) and your email in it
   ```

2. **Create everything**
   ```bash
   terraform init
   terraform apply
   ```
   This takes about 3 minutes. Afterwards, check your inbox and **confirm the SNS subscription email**, or the alarms won't reach you.

3. **Tell GitHub where to deploy.** In the repo on GitHub, go to Settings → Secrets and variables → Actions → **Variables** tab and add these four. They aren't secrets, so they go under Variables:

   | Variable | Value from |
   |---|---|
   | `AWS_REGION` | `terraform output -raw aws_region` |
   | `AWS_ROLE_ARN` | `terraform output -raw github_deploy_role_arn` |
   | `ECR_REPOSITORY_URL` | `terraform output -raw ecr_repository_url` |
   | `EC2_INSTANCE_ID` | `terraform output -raw ec2_instance_id` |

4. **First deploy.** Wait about 2 minutes after `apply` so the server can finish installing Docker. Then go to the Actions tab → "Build and deploy to AWS" → Run workflow. When it's green, open `terraform output -raw app_url`.

After this, every push to `main` redeploys automatically.

## Everyday commands

```bash
# Shell on the server (needs the Session Manager plugin for the AWS CLI)
aws ssm start-session --region eu-central-1 --target <instance-id>
sudo docker compose -f /opt/clinic/repo/devops/docker-compose.aws.yml ps

# Follow the app logs from your laptop
aws logs tail /seo-munjo-clinic/app --follow --region eu-central-1

# Evidence that the privacy controls are on (good for screenshots)
cd devops/terraform && ../scripts/check-privacy-controls.sh

# Reset the database (init.sql only runs on an empty volume)
sudo docker compose -f /opt/clinic/repo/devops/docker-compose.aws.yml down -v
# then re-run the workflow
```

## For the detection and TLS teammates

**Detection:** VPC Flow Logs record every connection. In CloudWatch → Logs Insights, pick `/seo-munjo-clinic/vpc-flow-logs` and run:

```
fields @timestamp, srcAddr, dstPort, action
| filter dstPort in [80, 443]
| stats count(*) as connections by dstPort, bin(5m)
```

Before TLS hardening, everything lands on port 80, which is readable by anyone on the path. After hardening it should move to 443. Flow logs show only who connected and on which port, not the packet contents. For packet capture, run `tcpdump` on the server through Session Manager: `sudo dnf install -y tcpdump && sudo tcpdump -i any -A port 80`.

**TLS hardening:** port 443 is open in the security group, and there is a starter ready. `devops/tls/Caddyfile` runs Caddy on 443 with its own certificate (`tls internal`) and forwards to the app. To turn it on, set `ENABLE_TLS=true` in `devops/deploy-settings.conf` and redeploy; `deploy.sh` then adds `docker-compose.tls.yml`. Port 80 keeps serving the leaky version for the before/after demo. For the session secret, `deploy.sh` already passes a strong random `SESSION_SECRET`, so the hardened `server.js` can use `process.env.SESSION_SECRET` instead of `'clinic123'`.

**Key anonymity:** Terraform creates a random 64-character `pseudonym_key` in Parameter Store (encrypted with our KMS key). The app receives it as `PSEUDONYM_KEY`. Locally it comes from `.env` (see `.env.example`).

## Cost

These are rough figures at normal Frankfurt prices. The t3.small is about $17/month if it runs 24/7. The public IP is about $3.60, the KMS key $1, and the 20 GB disk about $2. Logs and CloudTrail cost cents at this traffic. New accounts get free credits that cover this for months. To save credits, stop the instance when you aren't working (`aws ec2 stop-instances ...`). It keeps its IP and data.

On the new **Free plan**, if `terraform apply` refuses a service, either delete or comment out that resource block or upgrade the account to the Paid plan. Your credits still apply after upgrading.

**When the course is over:** `terraform destroy`. It removes everything, including the image registry and the log bucket.

## Files

```
devops/
  Dockerfile                 image for AWS (frontend baked in, runs as non-root)
  docker-compose.aws.yml     compose file used on EC2 (logs to CloudWatch, DB not exposed)
  docker-compose.tls.yml     adds Caddy on 443 when ENABLE_TLS=true
  deploy-settings.conf       switches read by deploy.sh (ENABLE_TLS)
  tls/Caddyfile              HTTPS starter for the hardened version
  scripts/deploy.sh          runs on EC2: reads SSM secrets, pulls image, starts, health-checks
  scripts/check-privacy-controls.sh   prints OK/FAIL for each control
  terraform/                 all AWS resources
.github/workflows/deploy-aws.yml      build -> push to ECR -> deploy through SSM
```

Terraform state (`terraform.tfstate`) contains the generated DB password. It is git-ignored; don't commit it or share it in the group chat.
