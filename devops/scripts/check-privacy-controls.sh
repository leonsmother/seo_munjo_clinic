#!/usr/bin/env bash
# Prints evidence that the AWS privacy controls are switched on.
# Run from devops/terraform after "terraform apply" (needs the AWS CLI + jq).
# Handy for screenshots in the report.
set -uo pipefail

REGION=$(terraform output -raw aws_region)
IID=$(terraform output -raw ec2_instance_id)
PROJECT=seo-munjo-clinic
ok()  { printf '  [OK]   %s\n' "$1"; }
bad() { printf '  [FAIL] %s\n' "$1"; }

echo "Checking $PROJECT in $REGION"

INST=$(aws ec2 describe-instances --region "$REGION" --instance-ids "$IID" --query 'Reservations[0].Instances[0]')

[ "$(jq -r '.MetadataOptions.HttpTokens' <<<"$INST")" = "required" ] \
  && ok "IMDSv2 enforced on EC2" || bad "IMDSv2 not enforced"

VOL=$(jq -r '.BlockDeviceMappings[0].Ebs.VolumeId' <<<"$INST")
[ "$(aws ec2 describe-volumes --region "$REGION" --volume-ids "$VOL" --query 'Volumes[0].Encrypted')" = "true" ] \
  && ok "EBS disk encrypted (KMS)" || bad "EBS disk not encrypted"

SG=$(jq -r '.SecurityGroups[0].GroupId' <<<"$INST")
RULES=$(aws ec2 describe-security-groups --region "$REGION" --group-ids "$SG" --query 'SecurityGroups[0].IpPermissions')
jq -e 'map(select(.FromPort==22)) | length == 0' <<<"$RULES" >/dev/null \
  && ok "No SSH port open (access via SSM only)" || bad "Port 22 is open"
jq -e '[.[].IpRanges[].CidrIp] | index("0.0.0.0/0") == null' <<<"$RULES" >/dev/null \
  && ok "Website not open to the whole internet" || bad "Security group allows 0.0.0.0/0"

[ "$(aws ssm get-parameter --region "$REGION" --name "/$PROJECT/db_password" --query Parameter.Type --output text)" = "SecureString" ] \
  && ok "DB password stored as encrypted SecureString" || bad "DB password not a SecureString"

[ "$(aws cloudtrail get-trail-status --region "$REGION" --name "$PROJECT-trail" --query IsLogging)" = "true" ] \
  && ok "CloudTrail is recording" || bad "CloudTrail is not recording"

VPC=$(jq -r '.VpcId' <<<"$INST")
[ "$(aws ec2 describe-flow-logs --region "$REGION" --filter Name=resource-id,Values="$VPC" --query 'length(FlowLogs)')" -gt 0 ] \
  && ok "VPC Flow Logs enabled" || bad "No VPC Flow Logs"

for LG in "/$PROJECT/app" "/$PROJECT/vpc-flow-logs"; do
  DAYS=$(aws logs describe-log-groups --region "$REGION" --log-group-name-prefix "$LG" --query 'logGroups[0].retentionInDays' --output text)
  [ "$DAYS" != "None" ] && ok "$LG keeps logs for $DAYS days only" || bad "$LG keeps logs forever"
done

echo
echo "Who read the DB password recently (from CloudTrail):"
aws cloudtrail lookup-events --region "$REGION" --max-results 5 \
  --lookup-attributes AttributeKey=EventName,AttributeValue=GetParameter \
  --query 'Events[].[EventTime,Username]' --output text
