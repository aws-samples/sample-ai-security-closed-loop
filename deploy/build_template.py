# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Generate the SecLoop CloudFormation template (JSON) from config.json.

usage: python3 -I build_template.py <config.json> <code_bucket> <code_key> <out.json>
       python3 -I build_template.py --boundary <out.json>   (permissions boundary stack)
"""
import json
import re
import sys

# ---------------------------------------------------------------- permissions boundary on every role of the main stack
# Fixed list (independent of config). It lives in its own stack (<stack>-boundary), deployed only by deploy/deploy.sh with the
# administrator's credentials: the console's CloudFormation service role may only create or change secloop-* roles that carry this
# boundary and cannot edit it, so a console update can never produce a role beyond these actions. (A stack remembers the service role
# of its last update, so keeping the boundary in the main stack would make later deploy.sh runs unable to change it.)
BOUNDARY = "secloop-permissions-boundary"
BOUNDARY_ACTIONS = [
    "aidevops:CreateBacklogTask", "aidevops:GetBacklogTask", "aidevops:ListExecutions", "aidevops:ListJournalRecords",
    "appconfig:GetLatestConfiguration", "appconfig:StartConfigurationSession", "cloudtrail:CreateTrail", "cloudtrail:DeleteTrail", "cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus", "cloudtrail:StartLogging",
    "config:DescribeConfigurationRecorders", "config:DescribeDeliveryChannels", "config:PutConfigurationRecorder", "config:PutDeliveryChannel",
    "config:StartConfigurationRecorder", "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query", "dynamodb:Scan", "dynamodb:UpdateItem",
    "ec2:CreateSecurityGroup", "ec2:CreateSnapshot", "ec2:CreateTags", "ec2:DeleteTags", "ec2:DescribeInstances", "ec2:DescribeNetworkInterfaces",
    "ec2:DescribeSecurityGroups", "ec2:ModifyNetworkInterfaceAttribute", "ec2:RevokeSecurityGroupEgress", "guardduty:ArchiveFindings", "guardduty:ListDetectors",
    "iam:AttachGroupPolicy", "iam:AttachRolePolicy", "iam:AttachUserPolicy", "iam:CreateAccessKey", "iam:CreateServiceLinkedRole",
    "iam:DeactivateMFADevice", "iam:DeleteAccessKey", "iam:DeleteLoginProfile", "iam:DeleteRolePolicy", "iam:DeleteUserPolicy",
    "iam:DetachGroupPolicy", "iam:DetachRolePolicy", "iam:DetachUserPolicy", "iam:GetAccountAuthorizationDetails", "iam:GetLoginProfile",
    "iam:GetPolicy", "iam:GetRole", "iam:GetRolePolicy", "iam:GetUser", "iam:GetUserPolicy", "iam:ListAccessKeys", "iam:ListAttachedGroupPolicies",
    "iam:ListAttachedRolePolicies", "iam:ListAttachedUserPolicies", "iam:ListMFADevices", "iam:ListPolicies", "iam:ListRolePolicies",
    "iam:ListUserPolicies", "iam:ListVirtualMFADevices", "iam:PassRole", "iam:PutRolePolicy", "iam:PutUserPolicy", "iam:TagMFADevice",
    "iam:TagPolicy", "iam:TagRole", "iam:TagUser", "iam:UntagRole", "iam:UntagUser", "iam:UpdateAccessKey", "identitystore:DescribeGroup",
    "identitystore:DescribeUser", "identitystore:ListGroupMemberships", "kms:Decrypt", "kms:GenerateDataKey", "lambda:InvokeFunction",
    "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents", "organizations:DescribeOrganization", "organizations:ListAWSServiceAccessForOrganization", "organizations:ListAccounts",
    "s3:GetAccountPublicAccessBlock", "s3:GetBucketAcl", "s3:GetBucketLocation", "s3:GetBucketPolicy", "s3:GetBucketPolicyStatus",
    "s3:GetBucketPublicAccessBlock", "s3:GetObject", "s3:ListBucket", "s3:PutBucketPolicy", "s3:PutObject", "securityhub:BatchEnableStandards",
    "securityhub:BatchImportFindings", "securityhub:BatchUpdateFindings", "securityhub:GetEnabledStandards", "securityhub:GetFindings",
    "ses:SendEmail", "sns:Publish", "ssm:GetAutomationExecution", "ssm:StartAutomationExecution", "sso:DescribePermissionSet",
    "sso:GetInlinePolicyForPermissionSet", "sso:ListAccountAssignments", "sso:ListAccountsForProvisionedPermissionSet", "sso:ListInstances",
    "sso:ListManagedPoliciesInPermissionSet", "sso:ListPermissionSets", "states:SendTaskFailure", "states:StartExecution", "sts:AssumeRole"]


if sys.argv[1:2] == ["--boundary"]:   # usage: build_template.py --boundary <out.json>
    json.dump({"AWSTemplateFormatVersion": "2010-09-09", "Description": "SecLoop permissions boundary (deployed by deploy/deploy.sh only)",
               "Resources": {"Boundary": {"Type": "AWS::IAM::ManagedPolicy", "Properties": {"ManagedPolicyName": BOUNDARY,
                   "Description": "SecLoop: permissions boundary for the roles of the SecLoop main stack",
                   "PolicyDocument": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": BOUNDARY_ACTIONS, "Resource": "*"}]}}}},
               "Outputs": {"BoundaryArn": {"Value": {"Ref": "Boundary"}}}}, open(sys.argv[2], "w"), indent=1)
    print(f"boundary template -> {sys.argv[2]}")
    sys.exit(0)

cfg_path, CODE_BUCKET, CODE_KEY, OUT = sys.argv[1:5]
CFG = json.load(open(cfg_path, encoding="utf-8"))
AG = CFG["analysis"]["agent"]
POLL_S = int(AG.get("pollMinutes", 5)) * 60

R, O = {}, {}
BOUNDARY_ARN = {"Fn::Sub": f"arn:aws:iam::${{AWS::AccountId}}:policy/{BOUNDARY}"}
sub = lambda s: {"Fn::Sub": s}          # noqa: E731
ref = lambda n: {"Ref": n}               # noqa: E731
att = lambda n, a: {"Fn::GetAtt": [n, a]}  # noqa: E731

# ---------------------------------------------------------------- storage
R["AuditBucket"] = {"Type": "AWS::S3::Bucket", "DeletionPolicy": "Retain", "UpdateReplacePolicy": "Retain", "Properties": {
    "BucketName": sub("secloop-audit-${AWS::AccountId}-${AWS::Region}"),
    "VersioningConfiguration": {"Status": "Enabled"},
    "ObjectLockEnabled": True,
    "ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {
        "Mode": CFG["audit"].get("objectLock", "GOVERNANCE") if CFG["audit"].get("objectLock") != "NONE" else "GOVERNANCE",
        "Days": int(CFG["audit"].get("devRetentionDays", 1))}}},  # dev/test stack: short retention so test objects can expire
    "PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "BlockPublicPolicy": True, "IgnorePublicAcls": True, "RestrictPublicBuckets": True},
    "BucketEncryption": {"ServerSideEncryptionConfiguration": [{"ServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}, "BucketKeyEnabled": True}]},
    "OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]},
    "LifecycleConfiguration": {"Rules": [{"Id": "tiering", "Status": "Enabled", "Transitions": [
        {"StorageClass": "STANDARD_IA", "TransitionInDays": max(30, int(CFG["audit"].get("iaAfter", 30)))},
        {"StorageClass": "GLACIER", "TransitionInDays": max(90, int(CFG["audit"].get("glacierAfter", 180)))}]}]}}}
R["AuditBucketPolicy"] = {"Type": "AWS::S3::BucketPolicy", "Properties": {"Bucket": ref("AuditBucket"), "PolicyDocument": {
    "Version": "2012-10-17", "Statement": [{"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
        "Resource": [att("AuditBucket", "Arn"), sub("${AuditBucket.Arn}/*")], "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}}}
R["ContainBackupBucket"] = {"Type": "AWS::S3::Bucket", "DeletionPolicy": "Retain", "UpdateReplacePolicy": "Retain", "Properties": {
    "BucketName": sub("secloop-contain-backup-${AWS::AccountId}-${AWS::Region}"), "VersioningConfiguration": {"Status": "Enabled"},
    "PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "BlockPublicPolicy": True, "IgnorePublicAcls": True, "RestrictPublicBuckets": True},
    "BucketEncryption": {"ServerSideEncryptionConfiguration": [{"ServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}, "BucketKeyEnabled": True}]},
    "OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}}}
# ---------------------------------------------------------------- prerequisites (created only when preflight found them missing; retained on stack deletion)
R["SecurityHub"] = {"Type": "AWS::SecurityHub::Hub", "Condition": "DoEnableSecurityHub", "DeletionPolicy": "Retain", "UpdateReplacePolicy": "Retain",
                    "Properties": {"EnableDefaultStandards": False, "ControlFindingGenerator": "SECURITY_CONTROL", "AutoEnableControls": False}}
# GuardDuty: only when the Region has no detector (an existing detector, e.g. managed by another team, is never changed).
# No Features list: GuardDuty enables its default protection plans for a new detector.
R["GuardDuty"] = {"Type": "AWS::GuardDuty::Detector", "Condition": "DoEnableGuardDuty", "DeletionPolicy": "Retain", "UpdateReplacePolicy": "Retain",
                  "Properties": {"Enable": True, "FindingPublishingFrequency": (CFG["ingestion"]["params"].get("gd") or {}).get("publishingFrequency", "FIFTEEN_MINUTES")}}
R["TrailBucket"] = {"Type": "AWS::S3::Bucket", "Condition": "DoCreateTrail", "DeletionPolicy": "Retain", "UpdateReplacePolicy": "Retain", "Properties": {
    "BucketName": sub("secloop-trail-${AWS::AccountId}-${AWS::Region}"), "VersioningConfiguration": {"Status": "Enabled"},
    "PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "BlockPublicPolicy": True, "IgnorePublicAcls": True, "RestrictPublicBuckets": True},
    "BucketEncryption": {"ServerSideEncryptionConfiguration": [{"ServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}, "BucketKeyEnabled": True}]},
    "OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}}}
TRAIL_ARN = sub("arn:aws:cloudtrail:${AWS::Region}:${AWS::AccountId}:trail/secloop-trail")
R["TrailBucketPolicy"] = {"Type": "AWS::S3::BucketPolicy", "Condition": "DoCreateTrail", "DeletionPolicy": "Retain", "Properties": {"Bucket": ref("TrailBucket"),
    "PolicyDocument": {"Version": "2012-10-17", "Statement": [
        {"Sid": "AclCheck", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"}, "Action": "s3:GetBucketAcl", "Resource": att("TrailBucket", "Arn"),
         "Condition": {"StringEquals": {"aws:SourceArn": TRAIL_ARN}}},
        {"Sid": "Write", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"}, "Action": "s3:PutObject",
         "Resource": sub("${TrailBucket.Arn}/AWSLogs/${AWS::AccountId}/*"),
         "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control", "aws:SourceArn": TRAIL_ARN}}},
        {"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": [att("TrailBucket", "Arn"), sub("${TrailBucket.Arn}/*")],
         "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}}}
R["Trail"] = {"Type": "AWS::CloudTrail::Trail", "Condition": "DoCreateTrail", "DependsOn": ["TrailBucketPolicy"], "DeletionPolicy": "Retain", "UpdateReplacePolicy": "Retain",
              "Properties": {"TrailName": "secloop-trail", "S3BucketName": ref("TrailBucket"), "IsLogging": True, "IsMultiRegionTrail": True,
                             "IncludeGlobalServiceEvents": True, "EnableLogFileValidation": True}}
R["ExternalAnalyzer"] = {"Type": "AWS::AccessAnalyzer::Analyzer", "Condition": "DoCreateExternalAnalyzer", "DeletionPolicy": "Retain", "UpdateReplacePolicy": "Retain",
                         "Properties": {"AnalyzerName": "secloop-external", "Type": "ACCOUNT"}}
R["UnusedAnalyzer"] = {"Type": "AWS::AccessAnalyzer::Analyzer", "Condition": "DoCreateUnusedAnalyzer", "DeletionPolicy": "Retain", "UpdateReplacePolicy": "Retain",
                       "Properties": {"AnalyzerName": "secloop-unused", "Type": "ACCOUNT_UNUSED_ACCESS", "AnalyzerConfiguration": {
                           "UnusedAccessConfiguration": {"UnusedAccessAge": int(CFG["ingestion"]["params"].get("aa_unused", {}).get("unusedAccessAge", 90))}}}}
R["ConfigBucket"] = {"Type": "AWS::S3::Bucket", "Condition": "DoCreateConfigRecorder", "DeletionPolicy": "Retain", "UpdateReplacePolicy": "Retain", "Properties": {
    "BucketName": sub("secloop-config-${AWS::AccountId}-${AWS::Region}"),
    "PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "BlockPublicPolicy": True, "IgnorePublicAcls": True, "RestrictPublicBuckets": True},
    "BucketEncryption": {"ServerSideEncryptionConfiguration": [{"ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]},
    "OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}}}
R["ConfigBucketPolicy"] = {"Type": "AWS::S3::BucketPolicy", "Condition": "DoCreateConfigRecorder", "DeletionPolicy": "Retain", "Properties": {"Bucket": ref("ConfigBucket"),
    "PolicyDocument": {"Version": "2012-10-17", "Statement": [
        {"Sid": "ConfigAclCheck", "Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"}, "Action": ["s3:GetBucketAcl", "s3:ListBucket"],
         "Resource": att("ConfigBucket", "Arn"), "Condition": {"StringEquals": {"AWS:SourceAccount": ref("AWS::AccountId")}}},
        {"Sid": "ConfigWrite", "Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"}, "Action": "s3:PutObject",
         "Resource": sub("${ConfigBucket.Arn}/AWSLogs/${AWS::AccountId}/Config/*"),
         "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control", "AWS:SourceAccount": ref("AWS::AccountId")}}},
        {"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": [att("ConfigBucket", "Arn"), sub("${ConfigBucket.Arn}/*")],
         "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}}}
# custom resource for prerequisites CloudFormation cannot express: Config service-linked role, FSBP standard, start the recorder
PREREQ_CODE = """
import json, time, urllib.request, boto3
def send(e, status, reason=""):
    body = json.dumps({"Status": status, "Reason": reason or "ok", "PhysicalResourceId": e.get("PhysicalResourceId") or e["LogicalResourceId"],
                       "StackId": e["StackId"], "RequestId": e["RequestId"], "LogicalResourceId": e["LogicalResourceId"], "Data": {}}).encode()
    url = e["ResponseURL"]
    if not url.startswith("https://"):
        raise ValueError("ResponseURL must be https")
    urllib.request.urlopen(urllib.request.Request(url, data=body, method="PUT", headers={"Content-Type": ""}), timeout=20)  # nosec B310 - https only
def retry(f, tries=12, wait=5):
    # a new service-linked role takes a few seconds to be usable by AWS Config
    for i in range(tries):
        try:
            return f()
        except Exception as x:
            if i == tries - 1 or "InsufficientDeliveryPolicy" in str(x) or "AccessDenied" in type(x).__name__:
                raise
            time.sleep(wait)
def recorder(p):
    cfg = boto3.client("config")
    if not cfg.describe_configuration_recorders()["ConfigurationRecorders"]:
        try:
            boto3.client("iam").create_service_linked_role(AWSServiceName="config.amazonaws.com")
        except Exception as x:
            if "has been taken" not in str(x) and "already exists" not in str(x).lower():
                raise
        retry(lambda: cfg.put_configuration_recorder(ConfigurationRecorder={"name": p["RecorderName"], "roleARN": p["RecorderRole"], "recordingGroup": {
            "allSupported": False, "includeGlobalResourceTypes": False,
            "resourceTypes": ["AWS::IAM::User", "AWS::IAM::Role", "AWS::IAM::Group", "AWS::IAM::Policy"]}}))
    if not cfg.describe_delivery_channels()["DeliveryChannels"]:
        retry(lambda: cfg.put_delivery_channel(DeliveryChannel={"name": p["RecorderName"], "s3BucketName": p["Bucket"]}))
def handler(e, ctx):
    try:
        p = e["ResourceProperties"]
        if e["RequestType"] in ("Create", "Update"):          # Delete: keep everything (same as the other prerequisites)
            if p.get("CreateRecorder") == "true":
                recorder(p)
            if p.get("EnableFsbp") == "true":
                sh = boto3.client("securityhub")
                if not sh.get_enabled_standards().get("StandardsSubscriptions"):
                    sh.batch_enable_standards(StandardsSubscriptionRequests=[{"StandardsArn": p["FsbpArn"]}])
            if p.get("StartRecorder") == "true":
                retry(lambda: boto3.client("config").start_configuration_recorder(ConfigurationRecorderName=p["RecorderName"]))
        send(e, "SUCCESS")
    except Exception as x:
        send(e, "FAILED", str(x)[:300])
"""
R["PrereqRole"] = {"Type": "AWS::IAM::Role", "Condition": "DoPrereqHelper", "Properties": {"RoleName": "secloop-prereq-setup",
    "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]},
    "ManagedPolicyArns": ["arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"],
    "Policies": [{"PolicyName": "prereq", "PolicyDocument": {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["securityhub:GetEnabledStandards", "securityhub:BatchEnableStandards"],
         "Resource": sub("arn:aws:securityhub:${AWS::Region}:${AWS::AccountId}:hub/default")},
        {"Effect": "Allow", "Action": ["config:PutConfigurationRecorder", "config:StartConfigurationRecorder"],   # only the recorder this stack creates
         "Resource": sub("arn:aws:config:${AWS::Region}:${AWS::AccountId}:configuration-recorder/secloop-config/*")},
        {"Effect": "Allow", "Action": "config:DescribeConfigurationRecorders", "Resource": sub("arn:aws:config:${AWS::Region}:${AWS::AccountId}:configuration-recorder/*")},
        # delivery-channel actions have no resource type in IAM; the code only creates the channel when the account has none
        {"Effect": "Allow", "Action": ["config:PutDeliveryChannel", "config:DescribeDeliveryChannels"], "Resource": "*"},
        {"Effect": "Allow", "Action": "iam:CreateServiceLinkedRole", "Resource": sub("arn:aws:iam::${AWS::AccountId}:role/aws-service-role/config.amazonaws.com/*"),
         "Condition": {"StringEquals": {"iam:AWSServiceName": "config.amazonaws.com"}}},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": sub("arn:aws:iam::${AWS::AccountId}:role/aws-service-role/config.amazonaws.com/*")}]}}]}}
R["PrereqFn"] = {"Type": "AWS::Lambda::Function", "Condition": "DoPrereqHelper", "Properties": {"FunctionName": "secloop-prereq-setup", "Runtime": "python3.13",
    "Handler": "index.handler", "Timeout": 120, "Role": att("PrereqRole", "Arn"), "Code": {"ZipFile": PREREQ_CODE}}}
# runs after the hub (if created) and the Config bucket policy (if created): Fn::If references give the ordering only when they exist.
# The Config recorder is created here rather than with AWS::Config::ConfigurationRecorder, whose handler can fail to stabilize in new accounts.
R["PrereqSetup"] = {"Type": "Custom::SecLoopPrereq", "Condition": "DoPrereqHelper", "Properties": {"ServiceToken": att("PrereqFn", "Arn"),
    "EnableFsbp": ref("EnableFsbp"), "FsbpArn": sub("arn:aws:securityhub:${AWS::Region}::standards/aws-foundational-security-best-practices/v/1.0.0"),
    "CreateRecorder": ref("CreateConfigRecorder"), "StartRecorder": ref("CreateConfigRecorder"), "RecorderName": "secloop-config",
    "RecorderRole": sub("arn:aws:iam::${AWS::AccountId}:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig"),
    "Bucket": {"Fn::If": ["DoCreateConfigRecorder", ref("ConfigBucket"), "none"]},
    "BucketPolicy": {"Fn::If": ["DoCreateConfigRecorder", ref("ConfigBucketPolicy"), "none"]},
    "Hub": {"Fn::If": ["DoEnableSecurityHub", ref("SecurityHub"), "existing"]}}}
# sliding-window counters for counting rules (e.g. bulk CreateUser); items expire by TTL
R["CountersTable"] = {"Type": "AWS::DynamoDB::Table", "Properties": {"TableName": "secloop-counters", "BillingMode": "PAY_PER_REQUEST",
    "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}, {"AttributeName": "sk", "AttributeType": "S"}],
    "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
    "TimeToLiveSpecification": {"AttributeName": "ttl", "Enabled": True}, "SSESpecification": {"SSEEnabled": True}}}
R["IncidentsTable"] = {"Type": "AWS::DynamoDB::Table", "Properties": {"TableName": "secloop-incidents", "BillingMode": "PAY_PER_REQUEST",
    "AttributeDefinitions": [{"AttributeName": "incident_key", "AttributeType": "S"}, {"AttributeName": "principal_key", "AttributeType": "S"}],
    "KeySchema": [{"AttributeName": "incident_key", "KeyType": "HASH"}],
    "GlobalSecondaryIndexes": [{"IndexName": "principal", "KeySchema": [{"AttributeName": "principal_key", "KeyType": "HASH"}],
                                "Projection": {"ProjectionType": "INCLUDE", "NonKeyAttributes": ["status", "rule", "priority", "last_seen", "title", "source", "corr"]}}],
    "PointInTimeRecoverySpecification": {"PointInTimeRecoveryEnabled": True}, "SSESpecification": {"SSEEnabled": True}}}

# ---------------------------------------------------------------- alert topics + verification sink
TOPICS = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low", "LOOP": "loop"}
for k, v in TOPICS.items():
    R[f"Topic{k}"] = {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": f"secloop-alerts-{v}", "KmsMasterKeyId": "alias/aws/sns"}}
R["AlertSink"] = {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": "secloop-alert-sink", "SqsManagedSseEnabled": True, "MessageRetentionPeriod": 1209600}}
R["AlertSinkPolicy"] = {"Type": "AWS::SQS::QueuePolicy", "Properties": {"Queues": [ref("AlertSink")], "PolicyDocument": {"Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"}, "Action": "sqs:SendMessage", "Resource": att("AlertSink", "Arn"),
                   "Condition": {"ArnEquals": {"aws:SourceArn": [ref(f"Topic{k}") for k in TOPICS]}}}]}}}
for k in TOPICS:
    R[f"Sink{k}"] = {"Type": "AWS::SNS::Subscription", "Properties": {"TopicArn": ref(f"Topic{k}"), "Protocol": "sqs", "Endpoint": att("AlertSink", "Arn")}}

# ---------------------------------------------------------------- runtime config (AppConfig)
R["AppConfigApp"] = {"Type": "AWS::AppConfig::Application", "Properties": {"Name": "secloop"}}
R["AppConfigEnv"] = {"Type": "AWS::AppConfig::Environment", "Properties": {"ApplicationId": ref("AppConfigApp"), "Name": "default"}}
R["AppConfigProfile"] = {"Type": "AWS::AppConfig::ConfigurationProfile", "Properties": {"ApplicationId": ref("AppConfigApp"), "Name": "runtime",
    "LocationUri": "hosted", "Type": "AWS.Freeform"}}
R["AppConfigVersion"] = {"Type": "AWS::AppConfig::HostedConfigurationVersion", "Properties": {"ApplicationId": ref("AppConfigApp"),
    "ConfigurationProfileId": ref("AppConfigProfile"), "ContentType": "application/json", "Content": json.dumps(CFG, ensure_ascii=False)}}
R["AppConfigDeployment"] = {"Type": "AWS::AppConfig::Deployment", "Properties": {"ApplicationId": ref("AppConfigApp"), "EnvironmentId": ref("AppConfigEnv"),
    "ConfigurationProfileId": ref("AppConfigProfile"), "ConfigurationVersion": ref("AppConfigVersion"), "DeploymentStrategyId": "AppConfig.AllAtOnce"}}

# ---------------------------------------------------------------- IAM
def role(name, service, statements, managed=True):
    p = {"RoleName": f"secloop-{name}", "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]},
        "Policies": [{"PolicyName": "secloop", "PolicyDocument": {"Version": "2012-10-17", "Statement": statements}}]}
    if managed:
        p["ManagedPolicyArns"] = ["arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"]
    return {"Type": "AWS::IAM::Role", "Properties": p}


APPCFG = {"Effect": "Allow", "Action": ["appconfig:StartConfigurationSession", "appconfig:GetLatestConfiguration"],
          "Resource": sub("arn:aws:appconfig:${AWS::Region}:${AWS::AccountId}:application/${AppConfigApp}/*")}
AUDIT = {"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": sub("${AuditBucket.Arn}/" + CFG["audit"].get("prefix", "ai-security-loop/") + "*")}
SH_PRODUCT = sub("arn:aws:securityhub:${AWS::Region}:${AWS::AccountId}:product/${AWS::AccountId}/default")
SH_HUB = sub("arn:aws:securityhub:${AWS::Region}:${AWS::AccountId}:hub/default")
TOPIC_ARNS = [ref(f"Topic{k}") for k in TOPICS]

R["CollectorRole"] = role("collector", "lambda.amazonaws.com", [APPCFG, AUDIT,
    {"Effect": "Allow", "Action": ["securityhub:BatchImportFindings"], "Resource": [SH_PRODUCT, SH_HUB]},
    {"Effect": "Allow", "Action": ["securityhub:GetFindings", "securityhub:BatchUpdateFindings"], "Resource": SH_HUB},
    {"Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:UpdateItem"], "Resource": att("IncidentsTable", "Arn")},
    {"Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:Query"], "Resource": att("CountersTable", "Arn")},
    {"Effect": "Allow", "Action": ["sso:ListInstances", "sso:ListPermissionSets", "sso:DescribePermissionSet", "sso:ListAccountAssignments",
                                   "sso:ListManagedPoliciesInPermissionSet", "sso:GetInlinePolicyForPermissionSet", "sso:ListAccountsForProvisionedPermissionSet",
                                   "identitystore:DescribeUser", "identitystore:DescribeGroup", "identitystore:ListGroupMemberships"], "Resource": "*"},
    {"Effect": "Allow", "Action": ["iam:GetAccountAuthorizationDetails", "iam:ListAccessKeys", "iam:GetLoginProfile"], "Resource": "*"},
    # public exposure scan: security groups and the network interfaces using them (read-only, no resource type in IAM)
    {"Effect": "Allow", "Action": ["ec2:DescribeSecurityGroups", "ec2:DescribeNetworkInterfaces"], "Resource": "*"},
    {"Effect": "Allow", "Action": "s3:PutObject", "Resource": [f"arn:aws:s3:::{CODE_BUCKET}/exposure/*", f"arn:aws:s3:::{CODE_BUCKET}/org/*"]}])
# SES: send only from the configured sender address (identity ARN of the address or of its domain)
SES_FROM = CFG["notify"].get("ses", {}).get("from", "")
# configuration-set/*: an identity may have a default configuration set, which SendEmail also authorizes against
SES = [{"Effect": "Allow", "Action": ["ses:SendEmail"], "Resource": [sub("arn:aws:ses:${AWS::Region}:${AWS::AccountId}:identity/*"),
                                                                    sub("arn:aws:ses:${AWS::Region}:${AWS::AccountId}:configuration-set/*")],
        "Condition": {"StringEquals": {"ses:FromAddress": SES_FROM}}}] if SES_FROM else []
R["PipelineRole"] = role("pipeline", "lambda.amazonaws.com", [APPCFG, AUDIT, *SES,
    {"Effect": "Allow", "Action": ["securityhub:BatchUpdateFindings", "securityhub:GetFindings", "securityhub:BatchImportFindings"], "Resource": [SH_HUB, SH_PRODUCT]},
    {"Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:Scan"], "Resource": att("IncidentsTable", "Arn")},
    {"Effect": "Allow", "Action": ["dynamodb:Query"], "Resource": sub("${IncidentsTable.Arn}/index/principal")},
    {"Effect": "Allow", "Action": ["guardduty:ArchiveFindings"], "Resource": sub("arn:aws:guardduty:${AWS::Region}:${AWS::AccountId}:detector/*")},
    {"Effect": "Allow", "Action": ["guardduty:ListDetectors", "ec2:DescribeInstances"], "Resource": "*"},   # read-only, no resource type in IAM
    {"Effect": "Allow", "Action": ["sns:Publish"], "Resource": TOPIC_ARNS},
    {"Effect": "Allow", "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*", "Condition": {"StringEquals": {"kms:ViaService": sub("sns.${AWS::Region}.amazonaws.com")}}},
    {"Effect": "Allow", "Action": ["states:SendTaskFailure"], "Resource": "*"},   # task-token action: no resource type in IAM
    {"Effect": "Allow", "Action": ["iam:ListAttachedUserPolicies", "iam:ListAttachedRolePolicies", "iam:ListAttachedGroupPolicies", "cloudtrail:GetTrailStatus",
                                   "iam:ListAccessKeys", "iam:ListUserPolicies", "iam:GetUserPolicy", "iam:ListRolePolicies", "iam:GetRolePolicy", "iam:GetLoginProfile"], "Resource": "*"}])
# DevOps Agent: only the agent space configured in config.analysis.agent.agentSpaceId (no statement when none is configured)
AGENT_SPACE = str(AG.get("agentSpaceId") or "")
if AGENT_SPACE and not re.fullmatch(r"[A-Za-z0-9-]{1,128}", AGENT_SPACE):
    sys.exit(f"invalid analysis.agent.agentSpaceId: {AGENT_SPACE!r}")
AGENT_STMTS = [{"Effect": "Allow", "Action": ["aidevops:CreateBacklogTask", "aidevops:GetBacklogTask", "aidevops:ListExecutions", "aidevops:ListJournalRecords"],
                "Resource": sub(f"arn:aws:aidevops:${{AWS::Region}}:${{AWS::AccountId}}:agentspace/{AGENT_SPACE}")}] if AGENT_SPACE else []
R["AgentFnRole"] = role("agent-caller", "lambda.amazonaws.com", [APPCFG, AUDIT, *SES,
    *AGENT_STMTS,
    {"Effect": "Allow", "Action": ["securityhub:BatchUpdateFindings"], "Resource": SH_HUB},
    {"Effect": "Allow", "Action": ["sns:Publish"], "Resource": TOPIC_ARNS},
    {"Effect": "Allow", "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*", "Condition": {"StringEquals": {"kms:ViaService": sub("sns.${AWS::Region}.amazonaws.com")}}}])
R["AutomationRole"] = {"Type": "AWS::IAM::Role", "Properties": {"RoleName": "secloop-automation", "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": {"Service": "ssm.amazonaws.com"}, "Action": "sts:AssumeRole",
     "Condition": {"StringEquals": {"aws:SourceAccount": ref("AWS::AccountId")}}}]},
    "Policies": [{"PolicyName": "secloop-remediation-scope", "PolicyDocument": {"Version": "2012-10-17", "Statement": [
        {"Sid": "IamOnlyScopedPrincipals", "Effect": "Allow", "Action": ["iam:DetachUserPolicy", "iam:DetachRolePolicy", "iam:DetachGroupPolicy",
            "iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:AttachGroupPolicy"],
         "Resource": [sub(f"arn:aws:iam::${{AWS::AccountId}}:{k}/*") for k in ("user", "role", "group")]},
        {"Sid": "TrailOnlyScoped", "Effect": "Allow", "Action": ["cloudtrail:StartLogging"],
         "Resource": sub("arn:aws:cloudtrail:*:${AWS::AccountId}:trail/*")},
        {"Sid": "ContainWriteScoped", "Effect": "Allow", "Action": ["iam:UpdateAccessKey", "iam:CreateAccessKey", "iam:DeleteAccessKey", "iam:DeleteLoginProfile",
            "iam:PutUserPolicy", "iam:DeleteUserPolicy", "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:DeactivateMFADevice",
            "iam:TagUser", "iam:UntagUser", "iam:TagRole", "iam:UntagRole", "iam:TagMFADevice", "iam:TagPolicy"],
         "Resource": [sub("arn:aws:iam::${AWS::AccountId}:user/*"), sub("arn:aws:iam::${AWS::AccountId}:role/*"),
                      sub("arn:aws:iam::${AWS::AccountId}:mfa/*")]},
        {"Sid": "ContainRead", "Effect": "Allow", "Action": ["iam:GetUser", "iam:GetUserPolicy", "iam:GetRole", "iam:ListUserPolicies", "iam:ListAttachedUserPolicies",
            "iam:ListAccessKeys", "iam:ListMFADevices", "iam:ListVirtualMFADevices", "iam:GetLoginProfile", "iam:GetPolicy", "iam:GetRolePolicy",
            "iam:ListPolicies", "iam:ListAttachedRolePolicies", "iam:ListRolePolicies", "organizations:ListAccounts", "sso:ListInstances",
            "s3:GetAccountPublicAccessBlock"], "Resource": "*"},
        {"Sid": "Ec2Read", "Effect": "Allow", "Action": ["ec2:DescribeInstances", "ec2:DescribeSecurityGroups", "ec2:DescribeNetworkInterfaces"],
         "Resource": "*"},   # Describe* actions have no resource type in IAM
        {"Sid": "Ec2IsolationGroup", "Effect": "Allow", "Action": ["ec2:CreateSecurityGroup"],
         "Resource": [sub("arn:aws:ec2:*:${AWS::AccountId}:vpc/*"), sub("arn:aws:ec2:*:${AWS::AccountId}:security-group/*")]},
        {"Sid": "Ec2IsolationEgress", "Effect": "Allow", "Action": ["ec2:RevokeSecurityGroupEgress"],
         "Resource": sub("arn:aws:ec2:*:${AWS::AccountId}:security-group/*"), "Condition": {"StringEquals": {"aws:ResourceTag/secloop": "isolation"}}},
        {"Sid": "Ec2SwapGroups", "Effect": "Allow", "Action": ["ec2:ModifyNetworkInterfaceAttribute"],
         "Resource": [sub("arn:aws:ec2:*:${AWS::AccountId}:network-interface/*"), sub("arn:aws:ec2:*:${AWS::AccountId}:security-group/*")]},
        {"Sid": "Ec2Tags", "Effect": "Allow", "Action": ["ec2:CreateTags", "ec2:DeleteTags"],
         "Resource": [sub(f"arn:aws:ec2:*:${{AWS::AccountId}}:{t}/*") for t in ("instance", "network-interface", "security-group")]
                     + ["arn:aws:ec2:*::snapshot/*"],   # snapshot ARNs carry no account
         "Condition": {"ForAllValues:StringLike": {"aws:TagKeys": ["secloop", "secloop:*"]}}},
        {"Sid": "Ec2ForensicSnapshot", "Effect": "Allow", "Action": ["ec2:CreateSnapshot"],
         "Resource": [sub("arn:aws:ec2:*:${AWS::AccountId}:volume/*"), "arn:aws:ec2:*::snapshot/*"]},
        {"Sid": "ContainBackupBucket", "Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:GetBucketPublicAccessBlock",
            "s3:GetBucketPolicyStatus", "s3:GetBucketAcl", "s3:GetObject", "s3:PutObject", "s3:GetBucketPolicy", "s3:PutBucketPolicy"],
         "Resource": [att("ContainBackupBucket", "Arn"), sub("${ContainBackupBucket.Arn}/*")]}]}}]}}   # AWSSupport-ContainIAMPrincipal does not call Secrets Manager
R["RemediationRole"] = role("remediation", "lambda.amazonaws.com", [APPCFG, AUDIT,
    {"Effect": "Allow", "Action": ["ssm:StartAutomationExecution"], "Resource": [
        sub("arn:aws:ssm:${AWS::Region}:${AWS::AccountId}:automation-definition/SecLoop-*"),
        sub("arn:aws:ssm:${AWS::Region}:${AWS::AccountId}:document/SecLoop-*"),
        sub("arn:aws:ssm:${AWS::Region}::document/AWSSupport-ContainIAMPrincipal"), sub("arn:aws:ssm:${AWS::Region}::automation-definition/AWSSupport-ContainIAMPrincipal:*"),
        sub("arn:aws:ssm:${AWS::Region}:${AWS::AccountId}:automation-execution/*")]},
    {"Effect": "Allow", "Action": ["ssm:GetAutomationExecution"], "Resource": sub("arn:aws:ssm:${AWS::Region}:${AWS::AccountId}:automation-execution/*")},
    {"Effect": "Allow", "Action": ["iam:PassRole"], "Resource": att("AutomationRole", "Arn"), "Condition": {"StringEquals": {"iam:PassedToService": "ssm.amazonaws.com"}}}])

# ---------------------------------------------------------------- Lambda functions
ENV = {"ACCOUNT_ID": ref("AWS::AccountId"), "AUDIT_BUCKET": ref("AuditBucket"), "AUDIT_PREFIX": CFG["audit"].get("prefix", "ai-security-loop/"),
       "INCIDENTS_TABLE": ref("IncidentsTable"), "APPCONFIG_APP": ref("AppConfigApp"), "APPCONFIG_ENV": ref("AppConfigEnv"),
       "APPCONFIG_PROFILE": ref("AppConfigProfile"), "AUTOMATION_ROLE_ARN": att("AutomationRole", "Arn"), "CONTAIN_BACKUP_BUCKET": ref("ContainBackupBucket"), "COUNTERS_TABLE": ref("CountersTable"),
       "ARTIFACTS_BUCKET": CODE_BUCKET,
       **{f"TOPIC_{k}": ref(f"Topic{k}") for k in TOPICS}}
FUNCS = {  # logical name: (handler, role, timeout)
    "CtCollector": ("ct_collector", "CollectorRole", 60), "IdcScanner": ("idc_scanner", "CollectorRole", 300), "IamScanner": ("iam_scanner", "CollectorRole", 900), "ReportLeak": ("report_leak", "CollectorRole", 30),
    "ExposureScanner": ("exposure_scanner", "CollectorRole", 900),
    "Triage": ("triage", "PipelineRole", 60), "Notify": ("notify", "PipelineRole", 30), "Digest": ("digest", "PipelineRole", 60),
    "AgentStart": ("agent_start", "AgentFnRole", 60), "AgentPoll": ("agent_poll", "AgentFnRole", 120),
    "ApprovalRequest": ("approval_request", "PipelineRole", 30), "ApprovalRecord": ("approval_record", "PipelineRole", 30),
    "RemediateStart": ("remediate_start", "RemediationRole", 30), "RemediateStatus": ("remediate_status", "RemediationRole", 30),
    "Verify": ("verify", "PipelineRole", 60), "Close": ("close", "PipelineRole", 60), "LoopFailure": ("loop_failure", "PipelineRole", 30),
    "SyncStatus": ("sync_status", "PipelineRole", 60),
}
for name, (h, r, t) in FUNCS.items():
    R[name] = {"Type": "AWS::Lambda::Function", "DependsOn": ["AppConfigDeployment"], "Properties": {
        "FunctionName": f"secloop-{h.replace('_', '-')}", "Runtime": "python3.13", "Handler": f"handlers.{h}", "Timeout": t, "MemorySize": 256,
        "Role": att(r, "Arn"), "Code": {"S3Bucket": CODE_BUCKET, "S3Key": CODE_KEY}, "Environment": {"Variables": ENV}}}
    R[f"{name}Logs"] = {"Type": "AWS::Logs::LogGroup", "DeletionPolicy": "Delete",
                        "Properties": {"LogGroupName": f"/aws/lambda/secloop-{h.replace('_', '-')}", "RetentionInDays": 30}}


# ---------------------------------------------------------------- SSM Automation runbooks
def runbook(name, desc, params, steps):
    return {"Type": "AWS::SSM::Document", "Properties": {"Name": name, "DocumentType": "Automation", "UpdateMethod": "NewVersion", "Content": {
        "schemaVersion": "0.3", "description": desc, "assumeRole": "{{ AutomationAssumeRole }}",
        "parameters": {"AutomationAssumeRole": {"type": "String"}, **params}, "mainSteps": steps}}}


PRINC = {"PrincipalType": {"type": "String", "allowedValues": ["user", "role", "group"]}, "PrincipalName": {"type": "String"}, "PolicyArn": {"type": "String"}}

R["RunbookDetach"] = runbook("SecLoop-DetachAdminPolicy", "SecLoop: detach a managed policy from an IAM principal", PRINC, [
    {"name": "route", "action": "aws:branch", "inputs": {"Choices": [
        {"NextStep": "detachUser", "Variable": "{{ PrincipalType }}", "StringEquals": "user"},
        {"NextStep": "detachRole", "Variable": "{{ PrincipalType }}", "StringEquals": "role"},
        {"NextStep": "detachGroup", "Variable": "{{ PrincipalType }}", "StringEquals": "group"}]}},
    {"name": "detachUser", "action": "aws:executeAwsApi", "isEnd": True, "inputs": {"Service": "iam", "Api": "DetachUserPolicy", "UserName": "{{ PrincipalName }}", "PolicyArn": "{{ PolicyArn }}"}},
    {"name": "detachRole", "action": "aws:executeAwsApi", "isEnd": True, "inputs": {"Service": "iam", "Api": "DetachRolePolicy", "RoleName": "{{ PrincipalName }}", "PolicyArn": "{{ PolicyArn }}"}},
    {"name": "detachGroup", "action": "aws:executeAwsApi", "isEnd": True, "inputs": {"Service": "iam", "Api": "DetachGroupPolicy", "GroupName": "{{ PrincipalName }}", "PolicyArn": "{{ PolicyArn }}"}}])
R["RunbookReattach"] = runbook("SecLoop-ReattachPolicy", "SecLoop rollback: re-attach a managed policy to an IAM principal", PRINC, [
    {"name": "route", "action": "aws:branch", "inputs": {"Choices": [
        {"NextStep": "attachUser", "Variable": "{{ PrincipalType }}", "StringEquals": "user"},
        {"NextStep": "attachRole", "Variable": "{{ PrincipalType }}", "StringEquals": "role"},
        {"NextStep": "attachGroup", "Variable": "{{ PrincipalType }}", "StringEquals": "group"}]}},
    {"name": "attachUser", "action": "aws:executeAwsApi", "isEnd": True, "inputs": {"Service": "iam", "Api": "AttachUserPolicy", "UserName": "{{ PrincipalName }}", "PolicyArn": "{{ PolicyArn }}"}},
    {"name": "attachRole", "action": "aws:executeAwsApi", "isEnd": True, "inputs": {"Service": "iam", "Api": "AttachRolePolicy", "RoleName": "{{ PrincipalName }}", "PolicyArn": "{{ PolicyArn }}"}},
    {"name": "attachGroup", "action": "aws:executeAwsApi", "isEnd": True, "inputs": {"Service": "iam", "Api": "AttachGroupPolicy", "GroupName": "{{ PrincipalName }}", "PolicyArn": "{{ PolicyArn }}"}}])
R["RunbookDisableKey"] = runbook("SecLoop-DisableAccessKey", "SecLoop: deactivate an IAM user access key (reversible)",
    {"UserName": {"type": "String"}, "AccessKeyId": {"type": "String"}}, [
    {"name": "deactivate", "action": "aws:executeAwsApi", "isEnd": True, "inputs": {"Service": "iam", "Api": "UpdateAccessKey",
     "UserName": "{{ UserName }}", "AccessKeyId": "{{ AccessKeyId }}", "Status": "Inactive"}}])
R["RunbookEnableKey"] = runbook("SecLoop-EnableAccessKey", "SecLoop rollback: re-activate an IAM user access key",
    {"UserName": {"type": "String"}, "AccessKeyId": {"type": "String"}}, [
    {"name": "activate", "action": "aws:executeAwsApi", "isEnd": True, "inputs": {"Service": "iam", "Api": "UpdateAccessKey",
     "UserName": "{{ UserName }}", "AccessKeyId": "{{ AccessKeyId }}", "Status": "Active"}}])
ISOLATE_EC2 = """
import json
def handler(events, context):
    ec2 = __import__("boto3").client("ec2")
    iid = events["InstanceId"]
    inst = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]
    vpc = inst["VpcId"]
    sgs = ec2.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [vpc]}, {"Name": "group-name", "Values": ["secloop-isolation"]}])["SecurityGroups"]
    if sgs:
        iso = sgs[0]["GroupId"]
    else:   # no ingress (default) and no egress (default egress rule revoked)
        iso = ec2.create_security_group(GroupName="secloop-isolation", Description="SecLoop: isolation, no inbound or outbound traffic", VpcId=vpc,
                                        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "secloop", "Value": "isolation"}]}])["GroupId"]
        ec2.revoke_security_group_egress(GroupId=iso, IpPermissions=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    changed = []
    for eni in inst["NetworkInterfaces"]:
        cur = [g["GroupId"] for g in eni["Groups"]]
        if cur == [iso]:
            continue
        # remember the original groups on the interface (rollback: SecLoop-RestoreEC2SecurityGroups)
        ec2.create_tags(Resources=[eni["NetworkInterfaceId"]], Tags=[{"Key": "secloop:original-sgs", "Value": ",".join(cur)[:256]}])
        ec2.modify_network_interface_attribute(NetworkInterfaceId=eni["NetworkInterfaceId"], Groups=[iso])
        changed.append(eni["NetworkInterfaceId"])
    ec2.create_tags(Resources=[iid], Tags=[{"Key": "secloop", "Value": "isolated"}])
    snaps, errors = [], []
    if str(events.get("Snapshot", "true")).lower() == "true":   # evidence: point-in-time copy of every EBS volume
        for m in inst.get("BlockDeviceMappings", []):
            v = (m.get("Ebs") or {}).get("VolumeId")
            if not v:
                continue
            try:   # the instance is already isolated: a failed snapshot is reported, not fatal
                snaps.append(ec2.create_snapshot(VolumeId=v, Description=f"SecLoop forensic snapshot of {iid}",
                                                 TagSpecifications=[{"ResourceType": "snapshot", "Tags": [{"Key": "secloop", "Value": "forensic"},
                                                                                                          {"Key": "secloop:instance", "Value": iid}]}])["SnapshotId"])
            except Exception as x:
                errors.append(f"{v}: {str(x)[:200]}")
    return {"IsolationGroup": iso, "Interfaces": changed, "Snapshots": snaps, "SnapshotErrors": errors}
"""
RESTORE_EC2 = """
def handler(events, context):
    ec2 = __import__("boto3").client("ec2")
    iid = events["InstanceId"]
    inst = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]
    restored = []
    ids = [e["NetworkInterfaceId"] for e in inst["NetworkInterfaces"]]
    # DescribeInstances does not return interface tags: read them from DescribeNetworkInterfaces
    for eni in ec2.describe_network_interfaces(NetworkInterfaceIds=ids)["NetworkInterfaces"] if ids else []:
        tags = {t["Key"]: t["Value"] for t in eni.get("TagSet", [])}
        orig = [g for g in tags.get("secloop:original-sgs", "").split(",") if g]
        if orig:
            ec2.modify_network_interface_attribute(NetworkInterfaceId=eni["NetworkInterfaceId"], Groups=orig)
            ec2.delete_tags(Resources=[eni["NetworkInterfaceId"]], Tags=[{"Key": "secloop:original-sgs"}])
            restored.append(eni["NetworkInterfaceId"])
    ec2.delete_tags(Resources=[iid], Tags=[{"Key": "secloop", "Value": "isolated"}])
    return {"Interfaces": restored}
"""
EC2_PARAMS = {"InstanceId": {"type": "String", "allowedPattern": "^i-[0-9a-f]{8,17}$"}}
R["RunbookIsolateEc2"] = runbook("SecLoop-IsolateEC2Instance",
    "SecLoop: isolate an EC2 instance - replace the security groups of every network interface with a no-traffic group (originals kept in a tag) "
    "and snapshot its EBS volumes. Already established connections tracked by the old groups may continue until they close.",
    {**EC2_PARAMS, "Snapshot": {"type": "String", "default": "true", "allowedValues": ["true", "false"]}}, [
    {"name": "isolate", "action": "aws:executeScript", "isEnd": True, "inputs": {"Runtime": "python3.11", "Handler": "handler", "Script": ISOLATE_EC2,
     "InputPayload": {"InstanceId": "{{ InstanceId }}", "Snapshot": "{{ Snapshot }}"}}, "outputs": [
        {"Name": "IsolationGroup", "Selector": "$.Payload.IsolationGroup", "Type": "String"}]}])
R["RunbookRestoreEc2"] = runbook("SecLoop-RestoreEC2SecurityGroups", "SecLoop rollback: give an isolated EC2 instance its original security groups back",
    EC2_PARAMS, [
    {"name": "restore", "action": "aws:executeScript", "isEnd": True, "inputs": {"Runtime": "python3.11", "Handler": "handler", "Script": RESTORE_EC2,
     "InputPayload": {"InstanceId": "{{ InstanceId }}"}}}])
R["RunbookTrail"] = runbook("SecLoop-RestoreCloudTrail", "SecLoop: restart logging on a CloudTrail trail", {"TrailName": {"type": "String"}}, [
    {"name": "startLogging", "action": "aws:executeAwsApi", "isEnd": True, "inputs": {"Service": "cloudtrail", "Api": "StartLogging", "Name": "{{ TrailName }}"}}])

# ---------------------------------------------------------------- Step Functions
fn = lambda n: att(n, "Arn")  # noqa: E731
RETRY = [{"ErrorEquals": ["Lambda.ServiceException", "Lambda.TooManyRequestsException", "Lambda.SdkClientException"], "IntervalSeconds": 2, "MaxAttempts": 3, "BackoffRate": 2}]
def task(f, nxt=None, **kw):
    s = {"Type": "Task", "Resource": fn(f), "Retry": RETRY, **kw}
    s.update({"Next": nxt} if nxt else {"End": True})
    return s


investigate = {"StartAt": "InvChoice", "States": {
    "InvChoice": {"Type": "Choice", "Choices": [{"Variable": "$.decision.investigate", "BooleanEquals": True, "Next": "AgentStart"}], "Default": "InvSkip"},
    "InvSkip": {"Type": "Pass", "End": True},
    "AgentStart": task("AgentStart", "AgentWait", InputPath="$.decision", ResultPath="$.agent",
                       Catch=[{"ErrorEquals": ["States.ALL"], "ResultPath": "$.agentError", "Next": "AgentFailed"}]),
    "AgentWait": {"Type": "Wait", "Seconds": POLL_S, "Next": "AgentPoll"},
    "AgentPoll": task("AgentPoll", "AgentDone", Parameters={"decision.$": "$.decision", "agent.$": "$.agent"}, ResultPath="$.agent",
                      Catch=[{"ErrorEquals": ["States.ALL"], "ResultPath": "$.agentError", "Next": "AgentFailed"}]),
    "AgentDone": {"Type": "Choice", "Choices": [{"Variable": "$.agent.done", "BooleanEquals": True, "Next": "InvEnd"}], "Default": "AgentWait"},
    "InvEnd": {"Type": "Succeed"},
    "AgentFailed": task("LoopFailure", None, Parameters={"decision.$": "$.decision", "error.$": "$.agentError"}, ResultPath="$.loop"),
}}
remediate = {"StartAt": "RemChoice", "States": {
    "RemChoice": {"Type": "Choice", "Choices": [{"Variable": "$.decision.remediation.executable", "BooleanEquals": True, "Next": "ApprovalChoice"}],
                  "Default": "CloseNotified"},
    "ApprovalChoice": {"Type": "Choice", "Choices": [{"Variable": "$.decision.remediation.approval_required", "BooleanEquals": True, "Next": "ApprovalRequest"}],
                       "Default": "RemediateStart"},
    "ApprovalRequest": {"Type": "Task", "Resource": "arn:aws:states:::lambda:invoke.waitForTaskToken",
                        "Parameters": {"FunctionName": fn("ApprovalRequest"), "Payload": {"decision.$": "$.decision", "token.$": "$$.Task.Token"}},
                        "ResultPath": "$.approval", "Next": "ApprovalRecord",
                        "Catch": [{"ErrorEquals": ["Rejected", "States.Timeout"], "ResultPath": "$.approvalError", "Next": "RecordRejected"}]},
    "ApprovalRecord": task("ApprovalRecord", "RemediateStart", Parameters={"decision.$": "$.decision", "approval.$": "$.approval"}, ResultPath="$.approvalRecord"),
    "RecordRejected": task("ApprovalRecord", "CloseRejected", Parameters={"decision.$": "$.decision", "approval": {"approved": False, "comment": "rejected"}},
                           ResultPath="$.approvalRecord"),
    "CloseRejected": task("Close", None, Parameters={"decision.$": "$.decision", "outcome": "rejected"}, ResultPath="$.close"),
    "RemediateStart": task("RemediateStart", "RemWait", InputPath="$.decision", ResultPath="$.remediation"),
    "RemWait": {"Type": "Wait", "Seconds": 15, "Next": "RemStatus"},
    "RemStatus": task("RemediateStatus", "RemDone", Parameters={"decision.$": "$.decision", "remediation.$": "$.remediation"}, ResultPath="$.remediation"),
    "RemDone": {"Type": "Choice", "Choices": [{"Variable": "$.remediation.done", "BooleanEquals": True, "Next": "VerifyWait"}], "Default": "RemWait"},
    "VerifyWait": {"Type": "Wait", "Seconds": 20, "Next": "Verify"},
    "Verify": task("Verify", "CloseRemediated", Parameters={"decision.$": "$.decision"}, ResultPath="$.verification"),
    "CloseRemediated": task("Close", None, Parameters={"decision.$": "$.decision", "outcome": "remediated", "verification.$": "$.verification"}, ResultPath="$.close"),
    "CloseNotified": task("Close", None, Parameters={"decision.$": "$.decision", "outcome": "notified"}, ResultPath="$.close"),
}}
body = {"StartAt": "Triage", "States": {
    "Triage": task("Triage", "SkipCheck", Parameters={"finding.$": "$.finding"}, ResultPath="$.decision"),
    "SkipCheck": {"Type": "Choice", "Choices": [{"Variable": "$.decision.skip", "BooleanEquals": True, "Next": "Skipped"}], "Default": "Notify"},
    "Skipped": {"Type": "Succeed"},
    "Notify": task("Notify", "Work", InputPath="$.decision", ResultPath="$.notify"),
    "Work": {"Type": "Parallel", "Branches": [investigate, remediate], "ResultPath": "$.work", "End": True},
}}
definition = {"Comment": "SecLoop: triage -> alert -> investigate || approve -> remediate -> verify -> close", "StartAt": "PerFinding", "States": {
    "PerFinding": {"Type": "Map", "ItemsPath": "$.detail.findings", "MaxConcurrency": 5, "ItemSelector": {"finding.$": "$$.Map.Item.Value"},
                   "ItemProcessor": {"ProcessorConfig": {"Mode": "INLINE"}, "StartAt": "Guard", "States": {
                       "Guard": {"Type": "Parallel", "Branches": [body], "End": True,
                                 "Catch": [{"ErrorEquals": ["States.ALL"], "ResultPath": "$.error", "Next": "LoopFailure"}]},
                       "LoopFailure": task("LoopFailure", None, Parameters={"error.$": "$.error", "finding.$": "$.finding"})}},
                   "End": True}}}
R["StatesRole"] = {"Type": "AWS::IAM::Role", "Properties": {"RoleName": "secloop-states", "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"}, "Action": "sts:AssumeRole"}]},
    "Policies": [{"PolicyName": "invoke", "PolicyDocument": {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": [att(n, "Arn") for n in FUNCS]}]}}]}}
# Lambda ARNs are embedded as ${Name.Arn} and resolved by Fn::Sub
_ds = json.dumps(definition, ensure_ascii=False)
for n in FUNCS:
    _ds = _ds.replace(json.dumps({"Fn::GetAtt": [n, "Arn"]}), json.dumps("${" + n + ".Arn}"))
R["Pipeline"] = {"Type": "AWS::StepFunctions::StateMachine", "Properties": {"StateMachineName": "secloop-pipeline", "RoleArn": att("StatesRole", "Arn"),
    "DefinitionString": {"Fn::Sub": _ds}}}

# ---------------------------------------------------------------- EventBridge
CT = "AWS API Call via CloudTrail"
PATTERNS = {
    "root_usage": {"detail-type": [CT, "AWS Console Sign In via CloudTrail"], "detail": {"userIdentity": {"type": ["Root"]}}},
    "root_access_key": {"source": ["aws.iam"], "detail-type": [CT], "detail": {"eventName": ["CreateAccessKey"], "userIdentity": {"type": ["Root"]}}},
    "console_no_mfa": {"detail-type": ["AWS Console Sign In via CloudTrail"], "detail": {"eventName": ["ConsoleLogin"], "additionalEventData": {"MFAUsed": ["No"]}}},
    "admin_policy": {"source": ["aws.iam"], "detail-type": [CT], "detail": {"eventName": ["AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy",
                                                                                         "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy"]}},
    "access_key_create": {"source": ["aws.iam"], "detail-type": [CT], "detail": {"eventName": ["CreateAccessKey"]}},
    "user_create": {"source": ["aws.iam"], "detail-type": [CT], "detail": {"eventName": ["CreateUser", "CreateLoginProfile"]}},
    "bulk_user_create": {"source": ["aws.iam"], "detail-type": [CT], "detail": {"eventName": ["CreateUser"], "userIdentity": {"type": ["IAMUser"]}}},
    "trust_change": {"source": ["aws.iam"], "detail-type": [CT], "detail": {"eventName": ["UpdateAssumeRolePolicy"]}},
    "mfa_removed": {"source": ["aws.iam"], "detail-type": [CT], "detail": {"eventName": ["DeactivateMFADevice", "DeleteVirtualMFADevice"]}},
    "sso_admin_assign": {"source": ["aws.sso"], "detail-type": [CT], "detail": {"eventName": ["CreateAccountAssignment"]}},
    "trail_tamper": {"source": ["aws.cloudtrail"], "detail-type": [CT], "detail": {"eventName": ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"]}},
    "detector_disable": {"source": ["aws.guardduty", "aws.securityhub", "aws.config", "aws.access-analyzer"], "detail-type": [CT],
                         "detail": {"eventName": ["DeleteDetector", "DisableSecurityHub", "StopConfigurationRecorder", "DeleteAnalyzer"]}},
    "sg_open_world": {"source": ["aws.ec2"], "detail-type": [CT], "detail": {"eventName": ["AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules"]}},
}
for rid, pat in PATTERNS.items():
    on = CFG["ingestion"]["sources"].get("ct_detect") and CFG["ingestion"]["ctRules"].get(rid, {}).get("on")
    lid = "Ct" + "".join(x.capitalize() for x in rid.split("_"))
    R[lid] = {"Type": "AWS::Events::Rule", "Properties": {"Name": f"secloop-ct-{rid}", "State": "ENABLED" if on else "DISABLED", "EventPattern": pat,
              "Targets": [{"Id": "collector", "Arn": att("CtCollector", "Arn"), "InputTransformer": {
                  "InputPathsMap": {}, "InputTemplate": '{"rule": "' + rid + '", "event": <aws.events.event.json>}'}}]}}
    R[lid + "Perm"] = {"Type": "AWS::Lambda::Permission", "Properties": {"FunctionName": ref("CtCollector"), "Action": "lambda:InvokeFunction",
                       "Principal": "events.amazonaws.com", "SourceArn": att(lid, "Arn")}}
R["EventsToStatesRole"] = {"Type": "AWS::IAM::Role", "Properties": {"RoleName": "secloop-events-to-states", "AssumeRolePolicyDocument": {"Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"}, "Action": "sts:AssumeRole"}]},
    "Policies": [{"PolicyName": "start", "PolicyDocument": {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:StartExecution", "Resource": ref("Pipeline")}]}}]}}
FINDINGS = {"source": ["aws.securityhub"], "detail-type": ["Security Hub Findings - Imported"]}
R["FindingsOwn"] = {"Type": "AWS::Events::Rule", "Properties": {"Name": "secloop-findings-own", "State": "ENABLED",
    "EventPattern": {**FINDINGS, "detail": {"findings": {"GeneratorId": [{"prefix": "secloop/"}], "RecordState": ["ACTIVE"], "Workflow": {"Status": ["NEW"]}}}},
    "Targets": [{"Id": "pipeline", "Arn": ref("Pipeline"), "RoleArn": att("EventsToStatesRole", "Arn")}]}}
R["FindingsIamControls"] = {"Type": "AWS::Events::Rule", "Properties": {"Name": "secloop-findings-iam-controls",
    "State": "ENABLED" if CFG["ingestion"]["sources"].get("cspm_iam") else "DISABLED",
    "EventPattern": {**FINDINGS, "detail": {"findings": {"Compliance": {"SecurityControlId": [{"prefix": "IAM."}], "Status": ["FAILED"]},
                                                         "RecordState": ["ACTIVE"], "Workflow": {"Status": ["NEW"]}}}},
    "Targets": [{"Id": "pipeline", "Arn": ref("Pipeline"), "RoleArn": att("EventsToStatesRole", "Arn")}]}}
R["FindingsAccessAnalyzer"] = {"Type": "AWS::Events::Rule", "Properties": {"Name": "secloop-findings-access-analyzer",
    "State": "ENABLED" if (CFG["ingestion"]["sources"].get("aa_ext") or CFG["ingestion"]["sources"].get("aa_unused")) else "DISABLED",
    "EventPattern": {**FINDINGS, "detail": {"findings": {"ProductName": ["IAM Access Analyzer"], "RecordState": ["ACTIVE"], "Workflow": {"Status": ["NEW"]}}}},
    "Targets": [{"Id": "pipeline", "Arn": ref("Pipeline"), "RoleArn": att("EventsToStatesRole", "Arn")}]}}
R["FindingsGuardDuty"] = {"Type": "AWS::Events::Rule", "Properties": {"Name": "secloop-findings-guardduty",
    "State": "ENABLED" if CFG["ingestion"]["sources"].get("gd") else "DISABLED",
    "EventPattern": {**FINDINGS, "detail": {"findings": {"ProductName": ["GuardDuty"], "RecordState": ["ACTIVE"], "Workflow": {"Status": ["NEW"]}}}},
    "Targets": [{"Id": "pipeline", "Arn": ref("Pipeline"), "RoleArn": att("EventsToStatesRole", "Arn")}]}}
# findings resolved / suppressed / archived outside the pipeline -> close incident (our own RESOLVED updates are no-ops: incident already closed)
R["FindingsResolved"] = {"Type": "AWS::Events::Rule", "Properties": {"Name": "secloop-findings-resolved", "State": "ENABLED",
    "EventPattern": {**FINDINGS, "detail": {"findings": {"$or": [
        {"GeneratorId": [{"prefix": "secloop/"}], "Workflow": {"Status": ["RESOLVED", "SUPPRESSED"]}},
        {"ProductName": ["IAM Access Analyzer"], "Workflow": {"Status": ["RESOLVED", "SUPPRESSED"]}},
        {"ProductName": ["IAM Access Analyzer"], "RecordState": ["ARCHIVED"]},
        {"ProductName": ["GuardDuty"], "Workflow": {"Status": ["RESOLVED", "SUPPRESSED"]}},
        {"ProductName": ["GuardDuty"], "RecordState": ["ARCHIVED"]},   # archived in GuardDuty (by a person or a suppression rule)
        {"Compliance": {"SecurityControlId": [{"prefix": "IAM."}], "Status": ["PASSED"]}},
        {"Compliance": {"SecurityControlId": [{"prefix": "IAM."}]}, "Workflow": {"Status": ["RESOLVED", "SUPPRESSED"]}}]}}},
    "Targets": [{"Id": "sync", "Arn": att("SyncStatus", "Arn")}]}}
R["FindingsResolvedPerm"] = {"Type": "AWS::Lambda::Permission", "Properties": {"FunctionName": ref("SyncStatus"), "Action": "lambda:InvokeFunction",
                             "Principal": "events.amazonaws.com", "SourceArn": att("FindingsResolved", "Arn")}}
# inline code of the member-account custom resource: AWS Config recorder (IAM resource types) only when the account has none
CONFIG_SETUP_CODE = """
import json, urllib.request, boto3
NAME = "secloop-org-config"
def send(e, status, pid, reason=""):
    body = json.dumps({"Status": status, "Reason": reason or "ok", "PhysicalResourceId": pid, "StackId": e["StackId"],
                       "RequestId": e["RequestId"], "LogicalResourceId": e["LogicalResourceId"], "Data": {}}).encode()
    url = e["ResponseURL"]
    if not url.startswith("https://"):
        raise ValueError("ResponseURL must be https")
    urllib.request.urlopen(urllib.request.Request(url, data=body, method="PUT", headers={"Content-Type": ""}), timeout=20)  # nosec B310 - https only
def handler(e, ctx):
    cfg, pid = boto3.client("config"), e.get("PhysicalResourceId", NAME + "-none")
    try:
        p = e["ResourceProperties"]
        if e["RequestType"] == "Create":
            if cfg.describe_configuration_recorders()["ConfigurationRecorders"]:
                pid = NAME + "-existing"          # the account already records: leave it alone
            else:
                try:
                    boto3.client("iam").create_service_linked_role(AWSServiceName="config.amazonaws.com")
                except Exception:
                    pass                              # already exists
                cfg.put_configuration_recorder(ConfigurationRecorder={"name": NAME, "roleARN": p["RoleArn"], "recordingGroup": {
                    "allSupported": False, "includeGlobalResourceTypes": False,
                    "resourceTypes": ["AWS::IAM::User", "AWS::IAM::Role", "AWS::IAM::Group", "AWS::IAM::Policy"]}})
                pid = NAME + "-created"               # from here on a rollback must remove what we made
                cfg.put_delivery_channel(DeliveryChannel={"name": NAME, "s3BucketName": p["Bucket"]})
                cfg.start_configuration_recorder(ConfigurationRecorderName=NAME)
                pid = NAME + "-created"
        elif e["RequestType"] == "Delete" and pid == NAME + "-created":
            for f, kw in ((cfg.stop_configuration_recorder, {"ConfigurationRecorderName": NAME}), (cfg.delete_delivery_channel, {"DeliveryChannelName": NAME}),
                          (cfg.delete_configuration_recorder, {"ConfigurationRecorderName": NAME})):
                try:
                    f(**kw)
                except Exception as x:
                    if "NoSuch" not in type(x).__name__ and "NoSuch" not in str(x):
                        raise
        send(e, "SUCCESS", pid)
    except Exception as x:
        send(e, "FAILED", pid, str(x)[:300])
"""

ORG_TRAIL_CODE = """
import json, time, urllib.request, boto3
def send(e, status, pid, reason=""):
    body = json.dumps({"Status": status, "Reason": reason or "ok", "PhysicalResourceId": pid, "StackId": e["StackId"],
                       "RequestId": e["RequestId"], "LogicalResourceId": e["LogicalResourceId"], "Data": {}}).encode()
    url = e["ResponseURL"]
    if not url.startswith("https://"):
        raise ValueError("ResponseURL must be https")
    urllib.request.urlopen(urllib.request.Request(url, data=body, method="PUT", headers={"Content-Type": ""}), timeout=20)  # nosec B310 - https only
def handler(e, ctx):
    ct, pid = boto3.client("cloudtrail"), e.get("PhysicalResourceId", "none")
    try:
        p = e["ResourceProperties"]
        if e["RequestType"] == "Create":
            for i in range(12):   # the bucket policy can take a moment to apply
                try:
                    arn = ct.create_trail(Name=p["Name"], S3BucketName=p["Bucket"], IsMultiRegionTrail=True, IsOrganizationTrail=True,
                                          IncludeGlobalServiceEvents=True, EnableLogFileValidation=True)["TrailARN"]
                    break
                except Exception as x:
                    if "InsufficientS3BucketPolicy" not in type(x).__name__ or i == 11:
                        raise
                    time.sleep(5)
            pid = arn                                   # from here on a rollback deletes the trail
            ct.start_logging(Name=arn)
        elif e["RequestType"] == "Delete" and pid.startswith("arn:aws:cloudtrail:"):
            try:
                ct.delete_trail(Name=pid)
            except Exception as x:
                if "TrailNotFound" not in type(x).__name__:
                    raise
        send(e, "SUCCESS", pid)
    except Exception as x:
        send(e, "FAILED", pid, str(x)[:300])
"""

# ---------------------------------------------------------------- organization mode (management account, or a delegated security account)
ORG = CFG.get("organization") or {}
if ORG.get("enabled"):
    ORG_ID, ROOT_ID = ORG["orgId"], ORG["rootId"]
    MEMBER_ROLE = "secloop-org-member"
    # deployment model: "delegated" = SecLoop runs in a dedicated security account that the management account registered as
    # delegated administrator (recommended); "management" = SecLoop runs in the organization management account
    DELEGATED = ORG.get("deployment", "management") == "delegated"
    MGMT = str(ORG.get("managementAccount") or "")
    if DELEGATED and not re.fullmatch(r"\d{12}", MGMT):
        sys.exit("organization.managementAccount is required for the delegated deployment model")
    SELECTED = ORG.get("scope", "all") == "selected"
    SCOPE = sorted({str(a) for a in ORG.get("accounts") or [] if re.fullmatch(r"\d{12}", str(a))})
    if SELECTED and len(SCOPE) != len(ORG.get("accounts") or []):
        sys.exit("organization.accounts must be 12-digit account IDs")
    # central bus: member accounts forward their CloudTrail management events here (only principals of this organization)
    R["OrgBus"] = {"Type": "AWS::Events::EventBus", "Properties": {"Name": "secloop-org"}}
    R["OrgBusPolicy"] = {"Type": "AWS::Events::EventBusPolicy", "Properties": {"EventBusName": ref("OrgBus"), "StatementId": "organization-put-events",
        "Statement": {"Effect": "Allow", "Principal": "*", "Action": "events:PutEvents", "Resource": att("OrgBus", "Arn"),
                      "Condition": {"StringEquals": {"aws:PrincipalOrgID": ORG_ID}}}}}
    for rid, pat in PATTERNS.items():
        on = CFG["ingestion"]["sources"].get("ct_detect") and CFG["ingestion"]["ctRules"].get(rid, {}).get("on")
        lid = "OrgCt" + "".join(x.capitalize() for x in rid.split("_"))
        R[lid] = {"Type": "AWS::Events::Rule", "Properties": {"Name": f"secloop-org-ct-{rid}", "EventBusName": ref("OrgBus"), "State": "ENABLED" if on else "DISABLED",
                  "EventPattern": pat, "Targets": [{"Id": "collector", "Arn": att("CtCollector", "Arn"), "InputTransformer": {
                      "InputPathsMap": {}, "InputTemplate": '{"rule": "' + rid + '", "event": <aws.events.event.json>}'}}]}}
        R[lid + "Perm"] = {"Type": "AWS::Lambda::Permission", "Properties": {"FunctionName": ref("CtCollector"), "Action": "lambda:InvokeFunction",
                           "Principal": "events.amazonaws.com", "SourceArn": att(lid, "Arn")}}
    # organization-wide Access Analyzer (zone of trust = organization); only created when none exists
    if ORG.get("createExternalAnalyzer"):
        R["OrgExternalAnalyzer"] = {"Type": "AWS::AccessAnalyzer::Analyzer", "DeletionPolicy": "Delete",
                                    "Properties": {"AnalyzerName": "secloop-org-external", "Type": "ORGANIZATION"}}
    if ORG.get("createUnusedAnalyzer"):
        R["OrgUnusedAnalyzer"] = {"Type": "AWS::AccessAnalyzer::Analyzer", "DeletionPolicy": "Delete", "Properties": {
            "AnalyzerName": "secloop-org-unused", "Type": "ORGANIZATION_UNUSED_ACCESS",
            "AnalyzerConfiguration": {"UnusedAccessConfiguration": {"UnusedAccessAge": int(CFG["ingestion"]["params"].get("aa_unused", {}).get("unusedAccessAge", 90))}}}}
    # organization trail: member accounts need a trail for CloudTrail events to reach EventBridge; only created when none exists
    if ORG.get("createOrgTrail"):
        # the bucket is retained when organization mode is turned off (audit logs): turning it on again reuses it
        if ORG.get("orgTrailBucketExists"):
            TB_NAME, TB_ARN = sub("secloop-org-trail-${AWS::AccountId}-${AWS::Region}"), sub("arn:aws:s3:::secloop-org-trail-${AWS::AccountId}-${AWS::Region}")
        else:
            TB_NAME, TB_ARN = ref("OrgTrailBucket"), att("OrgTrailBucket", "Arn")
        R["OrgTrailBucket"] = {"Type": "AWS::S3::Bucket", "DeletionPolicy": "Retain", "UpdateReplacePolicy": "Retain", "Properties": {
            "BucketName": sub("secloop-org-trail-${AWS::AccountId}-${AWS::Region}"), "VersioningConfiguration": {"Status": "Enabled"},
            "PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "BlockPublicPolicy": True, "IgnorePublicAcls": True, "RestrictPublicBuckets": True},
            "BucketEncryption": {"ServerSideEncryptionConfiguration": [{"ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]},
            "OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}}}
        if ORG.get("orgTrailBucketExists"):
            del R["OrgTrailBucket"]
        # an organization trail created by a delegated administrator is owned by the management account
        trail_arn = (f"arn:aws:cloudtrail:${{AWS::Region}}:{MGMT}:trail/secloop-org-trail" if DELEGATED
                     else "arn:aws:cloudtrail:${AWS::Region}:${AWS::AccountId}:trail/secloop-org-trail")
        trail_arn = sub(trail_arn)
        R["OrgTrailBucketPolicy"] = {"Type": "AWS::S3::BucketPolicy", "DeletionPolicy": "Retain", "Properties": {"Bucket": TB_NAME, "PolicyDocument": {
            "Version": "2012-10-17", "Statement": [
                {"Sid": "AclCheck", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"}, "Action": "s3:GetBucketAcl", "Resource": TB_ARN,
                 "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}}},
                {"Sid": "WriteAccount", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"}, "Action": "s3:PutObject",
                 "Resource": {"Fn::Join": ["", [TB_ARN, "/AWSLogs/", MGMT if DELEGATED else {"Ref": "AWS::AccountId"}, "/*"]]},
                 "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}}},
                {"Sid": "WriteOrganization", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"}, "Action": "s3:PutObject",
                 "Resource": {"Fn::Join": ["", [TB_ARN, "/AWSLogs/" + ORG_ID + "/*"]]}, "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}}},
                {"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": [TB_ARN, {"Fn::Join": ["", [TB_ARN, "/*"]]}],
                 "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}}}
        if ORG.get("orgTrailBucketPolicyExists"):   # retained with the bucket (same statements): keep it instead of creating a second one
            del R["OrgTrailBucketPolicy"]
        TRAIL_DEPS = ["OrgTrailBucketPolicy"] if "OrgTrailBucketPolicy" in R else []
        if not DELEGATED:
            R["OrgTrail"] = {"Type": "AWS::CloudTrail::Trail", "DependsOn": TRAIL_DEPS, "DeletionPolicy": "Delete",
                             "Properties": {"TrailName": "secloop-org-trail", "S3BucketName": TB_NAME, "IsLogging": True, "IsMultiRegionTrail": True,
                                            "IsOrganizationTrail": True, "IncludeGlobalServiceEvents": True, "EnableLogFileValidation": True}}
        else:
            # a delegated administrator creates the organization trail through the CloudTrail API; the trail then belongs to the
            # management account, which AWS::CloudTrail::Trail cannot read back from this account -> custom resource keyed by the trail ARN
            R["OrgTrailRole"] = {"Type": "AWS::IAM::Role", "Properties": {"RoleName": "secloop-org-trail-setup",
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]},
                "ManagedPolicyArns": ["arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"],
                "Policies": [{"PolicyName": "org-trail", "PolicyDocument": {"Version": "2012-10-17", "Statement": [
                    {"Effect": "Allow", "Action": ["cloudtrail:CreateTrail", "cloudtrail:StartLogging", "cloudtrail:DeleteTrail", "cloudtrail:GetTrailStatus"],
                     "Resource": sub(f"arn:aws:cloudtrail:${{AWS::Region}}:{MGMT}:trail/secloop-org-trail")},
                    {"Effect": "Allow", "Action": ["cloudtrail:DescribeTrails", "organizations:DescribeOrganization", "organizations:ListAWSServiceAccessForOrganization"],
                     "Resource": "*"},   # read-only; no resource type in IAM
                    {"Effect": "Allow", "Action": ["iam:GetRole", "iam:CreateServiceLinkedRole"],
                     "Resource": sub("arn:aws:iam::${AWS::AccountId}:role/aws-service-role/cloudtrail.amazonaws.com/*")}]}}]}}
            R["OrgTrailFn"] = {"Type": "AWS::Lambda::Function", "Properties": {"FunctionName": "secloop-org-trail-setup", "Runtime": "python3.13",
                "Handler": "index.handler", "Timeout": 180, "Role": att("OrgTrailRole", "Arn"), "Code": {"ZipFile": ORG_TRAIL_CODE}}}
            R["OrgTrail"] = {"Type": "Custom::SecLoopOrgTrail", "DependsOn": TRAIL_DEPS, "Properties": {
                "ServiceToken": att("OrgTrailFn", "Arn"), "Name": "secloop-org-trail", "Bucket": TB_NAME}}
    # central roles may enter the member role of any account in this organization
    ASSUME = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": f"arn:aws:iam::*:role/{MEMBER_ROLE}",
              "Condition": {"StringEquals": {"aws:ResourceOrgID": ORG_ID}}}
    for rn in ("CollectorRole", "PipelineRole", "RemediationRole"):
        R[rn]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"].append(ASSUME)
    R["CollectorRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"].append(
        {"Effect": "Allow", "Action": ["organizations:ListAccounts", "organizations:DescribeOrganization"], "Resource": "*"})
    # Security Hub standards of the managed accounts (console "组织管理" page): read, and enable FSBP after an administrator confirms
    R["CollectorRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"].append(
        {"Effect": "Allow", "Action": ["securityhub:GetEnabledStandards", "securityhub:BatchEnableStandards"], "Resource": SH_HUB})
    R["OrgStandards"] = {"Type": "AWS::Lambda::Function", "DependsOn": ["AppConfigDeployment"], "Properties": {
        "FunctionName": "secloop-org-standards", "Runtime": "python3.13", "Handler": "handlers.org_standards", "Timeout": 300, "MemorySize": 256,
        "Role": att("CollectorRole", "Arn"), "Code": {"S3Bucket": CODE_BUCKET, "S3Key": CODE_KEY}, "Environment": {"Variables": ENV}}}
    R["OrgStandardsLogs"] = {"Type": "AWS::Logs::LogGroup", "DeletionPolicy": "Delete",
                             "Properties": {"LogGroupName": "/aws/lambda/secloop-org-standards", "RetentionInDays": 30}}

    # ---- member account template (deployed by the StackSet to every account of the organization, new accounts included)
    M_R = {}
    central_roles = [f"arn:aws:iam::${{CentralAccount}}:role/secloop-{n}" for n in ("collector", "pipeline", "remediation")]
    # Monitor (仅监测): the member account gets no remediation path at all (no SSM start, no PassRole, no execution role, no runbooks).
    # Remediate (监测与处置): runbooks and an execution role in every member account.
    REMEDIATE = ORG.get("mode", "monitor") == "remediate"
    REMEDIATE_STMTS = [
            {"Effect": "Allow", "Action": ["ssm:StartAutomationExecution"], "Resource": [
                sub("arn:aws:ssm:${AWS::Region}:${AWS::AccountId}:automation-definition/SecLoopOrg-*"), sub("arn:aws:ssm:${AWS::Region}:${AWS::AccountId}:document/SecLoopOrg-*"),
                sub("arn:aws:ssm:${AWS::Region}::document/AWSSupport-ContainIAMPrincipal"), sub("arn:aws:ssm:${AWS::Region}::automation-definition/AWSSupport-ContainIAMPrincipal:*"),
                sub("arn:aws:ssm:${AWS::Region}:${AWS::AccountId}:automation-execution/*")]},
            {"Effect": "Allow", "Action": ["ssm:GetAutomationExecution"], "Resource": sub("arn:aws:ssm:${AWS::Region}:${AWS::AccountId}:automation-execution/*")},
            {"Effect": "Allow", "Action": ["ssm:GetParameter"], "Resource": sub("arn:aws:ssm:${AWS::Region}:${AWS::AccountId}:parameter/secloop-org/*")},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": sub("arn:aws:iam::${AWS::AccountId}:role/secloop-org-automation"),
             "Condition": {"StringEquals": {"iam:PassedToService": "ssm.amazonaws.com"}}}] if REMEDIATE else []
    M_R["MemberRole"] = {"Type": "AWS::IAM::Role", "Properties": {"RoleName": MEMBER_ROLE,
        "Description": "SecLoop organization mode: used by the central SecLoop account (scan, import findings" + (", remediate, re-check)" if REMEDIATE else "; monitor mode: no remediation)"),
        "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": sub("arn:aws:iam::${CentralAccount}:root")},
            "Action": "sts:AssumeRole", "Condition": {"ArnEquals": {"aws:PrincipalArn": [sub(a) for a in central_roles]}}}]},
        "Policies": [{"PolicyName": "secloop-org-member", "PolicyDocument": {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["securityhub:BatchImportFindings", "securityhub:GetFindings"], "Resource": [
                sub("arn:aws:securityhub:${AWS::Region}:${AWS::AccountId}:product/${AWS::AccountId}/default"), sub("arn:aws:securityhub:${AWS::Region}:${AWS::AccountId}:hub/default")]},
            # Security Hub standards: read in both modes; FSBP is enabled only when an administrator confirms it in the console
            {"Effect": "Allow", "Action": ["securityhub:GetEnabledStandards", "securityhub:BatchEnableStandards"],
             "Resource": sub("arn:aws:securityhub:${AWS::Region}:${AWS::AccountId}:hub/default")},
            {"Effect": "Allow", "Action": ["iam:GetAccountAuthorizationDetails", "iam:ListAccessKeys", "iam:GetLoginProfile", "iam:ListAttachedUserPolicies",
                "iam:ListAttachedRolePolicies", "iam:ListAttachedGroupPolicies", "iam:ListUserPolicies", "iam:GetUserPolicy", "iam:ListRolePolicies",
                "iam:GetRolePolicy", "cloudtrail:GetTrailStatus", "ec2:DescribeInstances", "ec2:DescribeSecurityGroups",
                "ec2:DescribeNetworkInterfaces"], "Resource": "*"},
            *REMEDIATE_STMTS]}}]}}
    if REMEDIATE:
        M_R["BackupBucket"] = {"Type": "AWS::S3::Bucket", "DeletionPolicy": "Retain", "UpdateReplacePolicy": "Retain", "Properties": {
            "VersioningConfiguration": {"Status": "Enabled"},   # generated name: a retained bucket from an earlier attempt must not block a retry
            "PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "BlockPublicPolicy": True, "IgnorePublicAcls": True, "RestrictPublicBuckets": True},
            "BucketEncryption": {"ServerSideEncryptionConfiguration": [{"ServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}, "BucketKeyEnabled": True}]}}}
        M_R["BackupBucketParam"] = {"Type": "AWS::SSM::Parameter", "Properties": {"Name": "/secloop-org/contain-backup-bucket", "Type": "String",
                                     "Value": ref("BackupBucket"), "Description": "SecLoop organization mode: identity containment backup bucket"}}
        auto = json.loads(json.dumps(R["AutomationRole"]))   # same scope as the central automation role, in the member account
        auto["Properties"]["RoleName"] = "secloop-org-automation"
        for st in auto["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]:
            if st.get("Sid") == "ContainBackupBucket":
                st["Resource"] = [att("BackupBucket", "Arn"), sub("${BackupBucket.Arn}/*")]
        M_R["AutomationRole"] = auto
        for lid in [k for k in R if k.startswith("Runbook")]:
            doc = json.loads(json.dumps(R[lid]))
            doc["Properties"]["Name"] = doc["Properties"]["Name"].replace("SecLoop-", "SecLoopOrg-")
            M_R[lid] = doc
    # forward CloudTrail management events that any detection rule could match to the central bus
    names = sorted({n for pat in PATTERNS.values() for n in (pat.get("detail", {}).get("eventName") or [])})
    M_R["ForwardRole"] = {"Type": "AWS::IAM::Role", "Properties": {"RoleName": "secloop-org-forward-events",
        "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"}, "Action": "sts:AssumeRole"}]},
        "Policies": [{"PolicyName": "put", "PolicyDocument": {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "events:PutEvents", "Resource": ref("CentralBusArn")}]}}]}}
    M_R["ForwardRule"] = {"Type": "AWS::Events::Rule", "Properties": {"Name": "secloop-org-forward-cloudtrail", "State": "ENABLED",
        "EventPattern": {"detail-type": [CT, "AWS Console Sign In via CloudTrail"], "$or": [
            {"detail": {"eventName": names}}, {"detail": {"userIdentity": {"type": ["Root"]}}}, {"detail-type": ["AWS Console Sign In via CloudTrail"]}]},
        "Targets": [{"Id": "central", "Arn": ref("CentralBusArn"), "RoleArn": att("ForwardRole", "Arn")}]}}
    # IAM.x controls need an AWS Config recorder: create one (IAM resources only) only if the account has none
    M_R["ConfigBucket"] = {"Type": "AWS::S3::Bucket", "DeletionPolicy": "Retain", "UpdateReplacePolicy": "Retain", "Properties": {
        "PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "BlockPublicPolicy": True, "IgnorePublicAcls": True, "RestrictPublicBuckets": True},
        "BucketEncryption": {"ServerSideEncryptionConfiguration": [{"ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}}}
    M_R["ConfigBucketPolicy"] = {"Type": "AWS::S3::BucketPolicy", "Properties": {"Bucket": ref("ConfigBucket"), "PolicyDocument": {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"}, "Action": ["s3:GetBucketAcl", "s3:ListBucket"], "Resource": att("ConfigBucket", "Arn"),
         "Condition": {"StringEquals": {"AWS:SourceAccount": ref("AWS::AccountId")}}},
        {"Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"}, "Action": "s3:PutObject", "Resource": sub("${ConfigBucket.Arn}/AWSLogs/${AWS::AccountId}/Config/*"),
         "Condition": {"StringEquals": {"AWS:SourceAccount": ref("AWS::AccountId"), "s3:x-amz-acl": "bucket-owner-full-control"}}},
        {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": [att("ConfigBucket", "Arn"), sub("${ConfigBucket.Arn}/*")],
         "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}}}
    M_R["ConfigSetupRole"] = {"Type": "AWS::IAM::Role", "Properties": {"RoleName": "secloop-org-config-setup",
        "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]},
        "ManagedPolicyArns": ["arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"],
        "Policies": [{"PolicyName": "config", "PolicyDocument": {"Version": "2012-10-17", "Statement": [
            # recorder writes only on the recorder this stack creates; listing needs every recorder ARN (read-only)
            {"Effect": "Allow", "Action": ["config:PutConfigurationRecorder", "config:StartConfigurationRecorder", "config:StopConfigurationRecorder",
                                           "config:DeleteConfigurationRecorder"],
             "Resource": sub("arn:aws:config:${AWS::Region}:${AWS::AccountId}:configuration-recorder/secloop-org-config/*")},
            {"Effect": "Allow", "Action": "config:DescribeConfigurationRecorders", "Resource": sub("arn:aws:config:${AWS::Region}:${AWS::AccountId}:configuration-recorder/*")},
            # delivery-channel actions have no resource type in IAM; the code only touches the channel named secloop-org-config
            {"Effect": "Allow", "Action": ["config:PutDeliveryChannel", "config:DeleteDeliveryChannel"], "Resource": "*"},
            {"Effect": "Allow", "Action": "iam:CreateServiceLinkedRole", "Resource": sub("arn:aws:iam::${AWS::AccountId}:role/aws-service-role/config.amazonaws.com/*"),
             "Condition": {"StringEquals": {"iam:AWSServiceName": "config.amazonaws.com"}}},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": sub("arn:aws:iam::${AWS::AccountId}:role/aws-service-role/config.amazonaws.com/*")}]}}]}}
    M_R["ConfigSetupFn"] = {"Type": "AWS::Lambda::Function", "Properties": {"FunctionName": "secloop-org-config-setup", "Runtime": "python3.13",
        "Handler": "index.handler", "Timeout": 60, "Role": att("ConfigSetupRole", "Arn"), "Code": {"ZipFile": CONFIG_SETUP_CODE}}}
    M_R["ConfigSetup"] = {"Type": "Custom::SecLoopConfigRecorder", "DependsOn": ["ConfigBucketPolicy"], "Properties": {
        "ServiceToken": att("ConfigSetupFn", "Arn"), "Bucket": ref("ConfigBucket"),
        "RoleArn": sub("arn:aws:iam::${AWS::AccountId}:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig")}}
    # guard: the central (security) account is covered by the main stack; if a stack instance ever lands there, it creates nothing
    for _v in M_R.values():
        _v["Condition"] = "NotCentral"
    M_R["Placeholder"] = {"Type": "AWS::CloudFormation::WaitConditionHandle"}   # a stack needs at least one resource
    member_tpl = {"AWSTemplateFormatVersion": "2010-09-09", "Description": "SecLoop organization member account (deployed by StackSet secloop-org-member)",
                  "Parameters": {"CentralAccount": {"Type": "String"}, "CentralBusArn": {"Type": "String"}},
                  "Conditions": {"NotCentral": {"Fn::Not": [{"Fn::Equals": [ref("AWS::AccountId"), ref("CentralAccount")]}]}}, "Resources": M_R}
    body = json.dumps(member_tpl, ensure_ascii=False, separators=(",", ":"))
    assert len(body.encode()) < 51200, f"member template too large for TemplateBody: {len(body.encode())} bytes"
    # deployment targets:
    #   scope "all"      -> the whole organization, new accounts join automatically; the security account itself is excluded
    #                       (a service-managed StackSet never deploys to the management account)
    #   scope "selected" -> only the selected accounts (security account excluded); no automatic deployment to new accounts
    if SELECTED:
        targets = [a for a in SCOPE if a not in (MGMT,)]
        groups = [{"DeploymentTargets": {"OrganizationalUnitIds": [ROOT_ID], "Accounts": targets, "AccountFilterType": "INTERSECTION"},
                   "Regions": [ref("AWS::Region")]}] if targets else []
        auto = {"Enabled": False}
    else:
        dt = {"OrganizationalUnitIds": [ROOT_ID]}
        if DELEGATED:
            dt.update({"Accounts": [ref("AWS::AccountId")], "AccountFilterType": "DIFFERENCE"})
        groups = [{"DeploymentTargets": dt, "Regions": [ref("AWS::Region")]}]
        auto = {"Enabled": True, "RetainStacksOnAccountRemoval": False}
    R["OrgStackSet"] = {"Type": "AWS::CloudFormation::StackSet", "Properties": {
        "StackSetName": "secloop-org-member", "Description": "SecLoop organization mode: member account resources",
        "PermissionModel": "SERVICE_MANAGED", "AutoDeployment": auto, "CallAs": "DELEGATED_ADMIN" if DELEGATED else "SELF",
        "Capabilities": ["CAPABILITY_NAMED_IAM"], "TemplateBody": body,
        "Parameters": [{"ParameterKey": "CentralAccount", "ParameterValue": ref("AWS::AccountId")},
                       {"ParameterKey": "CentralBusArn", "ParameterValue": att("OrgBus", "Arn")}],
        "OperationPreferences": {"FailureTolerancePercentage": 100, "MaxConcurrentPercentage": 25, "RegionConcurrencyType": "PARALLEL"},
        **({"StackInstancesGroup": groups} if groups else {})}}
    O["OrgBusArn"] = {"Value": att("OrgBus", "Arn")}
    O["OrgStackSet"] = {"Value": "secloop-org-member"}

RATE = {"1h": "rate(1 hour)", "6h": "rate(6 hours)", "24h": "rate(1 day)"}
scan_rate = lambda sid: RATE.get(CFG["ingestion"]["params"].get(sid, {}).get("interval", "24h"), "rate(1 day)")  # noqa: E731
SCHED = {"IdcSchedule": ("IdcScanner", scan_rate("idc_scan"), CFG["ingestion"]["sources"].get("idc_scan")),
         "IamSchedule": ("IamScanner", scan_rate("iam_scan"), CFG["ingestion"]["sources"].get("iam_scan")),
         "ExposureSchedule": ("ExposureScanner", scan_rate("exposure_scan"), CFG["ingestion"]["sources"].get("exposure_scan")),
         "DigestSchedule": ("Digest", "cron(30 1 * * ? *)", True)}  # 09:30 Asia/Shanghai
for lid, (f, expr, on) in SCHED.items():
    R[lid] = {"Type": "AWS::Events::Rule", "Properties": {"Name": f"secloop-{lid.lower()}", "ScheduleExpression": expr, "State": "ENABLED" if on else "DISABLED",
              "Targets": [{"Id": "fn", "Arn": att(f, "Arn")}]}}
    R[lid + "Perm"] = {"Type": "AWS::Lambda::Permission", "Properties": {"FunctionName": ref(f), "Action": "lambda:InvokeFunction",
                       "Principal": "events.amazonaws.com", "SourceArn": att(lid, "Arn")}}

for k in ("AuditBucket", "IncidentsTable", "Pipeline", "AlertSink", "AppConfigApp", "AppConfigEnv", "AppConfigProfile"):
    O[k] = {"Value": ref(k)}
O["AlertSinkUrl"] = {"Value": ref("AlertSink")}
O["AuditLogS3Uri"] = {"Value": sub("s3://${AuditBucket}/" + CFG["audit"].get("prefix", "ai-security-loop/")), "Description": "审计日志位置"}
O["CodeS3Bucket"] = {"Value": CODE_BUCKET, "Description": "Lambda 代码包所在桶（控制台更新栈时复用）"}
O["CodeS3Key"] = {"Value": CODE_KEY}
# one Lambda permission at a time per function: parallel AddPermission / RemovePermission on the same function fail with 409
_prev = {}
for _lid in sorted(k for k, v in R.items() if v["Type"] == "AWS::Lambda::Permission"):
    _fn = json.dumps(R[_lid]["Properties"]["FunctionName"], sort_keys=True)
    if _fn in _prev:
        R[_lid]["DependsOn"] = sorted(set(R[_lid].get("DependsOn", [])) | {_prev[_fn]})
    _prev[_fn] = _lid

for _n, _r in R.items():
    if _r["Type"] != "AWS::IAM::Role":
        continue
    _acts = {a for p in _r["Properties"].get("Policies", []) for st in p["PolicyDocument"]["Statement"]
             for a in ([st["Action"]] if isinstance(st["Action"], str) else st["Action"])}
    if _acts - set(BOUNDARY_ACTIONS):
        sys.exit(f"{_n}: actions outside {BOUNDARY}: {sorted(_acts - set(BOUNDARY_ACTIONS))}")
    _r["Properties"]["PermissionsBoundary"] = BOUNDARY_ARN

tpl = {"AWSTemplateFormatVersion": "2010-09-09", "Description": "SecLoop v0.1 (identity + CloudTrail activity detection)",
       "Parameters": {**{p: {"Type": "String", "Default": "false", "AllowedValues": ["true", "false"], "Description": "由 deploy/preflight.py 检测：前置条件缺失时为 true"}
                         for p in ("EnableSecurityHub", "CreateTrail", "CreateExternalAnalyzer", "CreateUnusedAnalyzer", "CreateConfigRecorder", "EnableFsbp",
                                   "EnableGuardDuty")}},
       "Conditions": {"DoEnableSecurityHub": {"Fn::Equals": [ref("EnableSecurityHub"), "true"]},
                      "DoEnableGuardDuty": {"Fn::Equals": [ref("EnableGuardDuty"), "true"]},
                      "DoCreateTrail": {"Fn::Equals": [ref("CreateTrail"), "true"]}, "DoCreateExternalAnalyzer": {"Fn::Equals": [ref("CreateExternalAnalyzer"), "true"]},
                      "DoCreateUnusedAnalyzer": {"Fn::Equals": [ref("CreateUnusedAnalyzer"), "true"]},
                      "DoCreateConfigRecorder": {"Fn::Equals": [ref("CreateConfigRecorder"), "true"]},
                      "DoEnableFsbp": {"Fn::Equals": [ref("EnableFsbp"), "true"]},
                      "DoPrereqHelper": {"Fn::Or": [{"Condition": "DoEnableFsbp"}, {"Condition": "DoCreateConfigRecorder"}]}}, "Resources": R, "Outputs": O}
json.dump(tpl, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print(f"template: {len(R)} resources -> {OUT}")
