# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Generate the CloudFormation template of the hosted console (stack secloop-console).

Browser -> CloudFront (HTTPS) -> private S3 (OAC) for the static console; /api/* -> API Gateway HTTP API (Cognito JWT
authorizer on every route) -> console Lambda. Cognito: no self sign-up, TOTP MFA required, groups SecLoopAdmin /
SecLoopViewer. "Update" regenerates the main template and updates the main stack as a dedicated CloudFormation role.

usage: python3 -I build_console_template.py <main_stack_name> <out.json>
"""
import json
import sys

MAIN_STACK, OUT = sys.argv[1:3]
R, O = {}, {}
sub = lambda s: {"Fn::Sub": s}          # noqa: E731
ref = lambda n: {"Ref": n}               # noqa: E731
att = lambda n, a: {"Fn::GetAtt": [n, a]}  # noqa: E731
P = {k: {"Type": "String"} for k in ("CodeBucket", "CodeKey", "AuditBucket", "AuditPrefix", "IncidentsTable")}
MAIN_STACK_ARN = sub(f"arn:aws:cloudformation:${{AWS::Region}}:${{AWS::AccountId}}:stack/{MAIN_STACK}/*")
BPA = {"BlockPublicAcls": True, "BlockPublicPolicy": True, "IgnorePublicAcls": True, "RestrictPublicBuckets": True}

# ---------------------------------------------------------------- static site: private bucket, CloudFront with OAC
R["SiteBucket"] = {"Type": "AWS::S3::Bucket", "Properties": {
    "PublicAccessBlockConfiguration": BPA, "OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]},
    "BucketEncryption": {"ServerSideEncryptionConfiguration": [{"ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]},
    "VersioningConfiguration": {"Status": "Enabled"}}}
R["SiteOac"] = {"Type": "AWS::CloudFront::OriginAccessControl", "Properties": {"OriginAccessControlConfig": {
    "Name": sub("secloop-console-${AWS::AccountId}"), "OriginAccessControlOriginType": "s3", "SigningBehavior": "always", "SigningProtocol": "sigv4"}}}
API_DOMAIN = sub("${Api}.execute-api.${AWS::Region}.amazonaws.com")
R["Distribution"] = {"Type": "AWS::CloudFront::Distribution", "Properties": {"DistributionConfig": {
    "Enabled": True, "Comment": "SecLoop console", "DefaultRootObject": "index.html", "PriceClass": "PriceClass_100", "HttpVersion": "http2",
    "Origins": [
        {"Id": "site", "DomainName": att("SiteBucket", "RegionalDomainName"), "OriginAccessControlId": att("SiteOac", "Id"),
         "S3OriginConfig": {"OriginAccessIdentity": ""}},
        {"Id": "api", "DomainName": API_DOMAIN, "CustomOriginConfig": {"OriginProtocolPolicy": "https-only", "OriginSSLProtocols": ["TLSv1.2"]}}],
    "DefaultCacheBehavior": {"TargetOriginId": "site", "ViewerProtocolPolicy": "redirect-to-https", "Compress": True,
                             "CachePolicyId": "4135ea2d-6df8-44a3-9df3-4b5a84be39ad",            # Managed-CachingDisabled (small static app, always fresh)
                             "ResponseHeadersPolicyId": "67f7725c-6f97-4210-82d7-5512b31e9d03"},  # Managed-SecurityHeadersPolicy
    "CacheBehaviors": [{"PathPattern": "/api/*", "TargetOriginId": "api", "ViewerProtocolPolicy": "https-only",
                        "AllowedMethods": ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"],
                        "CachePolicyId": "4135ea2d-6df8-44a3-9df3-4b5a84be39ad",
                        "OriginRequestPolicyId": "b689b0a8-53d0-40ab-baf2-68738e2966ac",          # Managed-AllViewerExceptHostHeader (keeps Authorization)
                        "ResponseHeadersPolicyId": "67f7725c-6f97-4210-82d7-5512b31e9d03"}],
    "ViewerCertificate": {"CloudFrontDefaultCertificate": True}}}}
R["SiteBucketPolicy"] = {"Type": "AWS::S3::BucketPolicy", "Properties": {"Bucket": ref("SiteBucket"), "PolicyDocument": {"Version": "2012-10-17", "Statement": [
    {"Sid": "CloudFrontOnly", "Effect": "Allow", "Principal": {"Service": "cloudfront.amazonaws.com"}, "Action": "s3:GetObject",
     "Resource": sub("${SiteBucket.Arn}/*"),
     "Condition": {"StringEquals": {"AWS:SourceArn": sub("arn:aws:cloudfront::${AWS::AccountId}:distribution/${Distribution}")}}},
    {"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": [att("SiteBucket", "Arn"), sub("${SiteBucket.Arn}/*")],
     "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}}}
SITE = sub("https://${Distribution.DomainName}")

# ---------------------------------------------------------------- Cognito: admin-created users only, TOTP MFA, two groups
R["UserPool"] = {"Type": "AWS::Cognito::UserPool", "Properties": {
    "UserPoolName": "secloop-console", "UsernameAttributes": ["email"], "AutoVerifiedAttributes": ["email"],
    "AdminCreateUserConfig": {"AllowAdminCreateUserOnly": True}, "MfaConfiguration": "ON", "EnabledMfas": ["SOFTWARE_TOKEN_MFA"],
    "Policies": {"PasswordPolicy": {"MinimumLength": 14, "RequireLowercase": True, "RequireUppercase": True, "RequireNumbers": True,
                                    "RequireSymbols": True, "TemporaryPasswordValidityDays": 1}},
    "AccountRecoverySetting": {"RecoveryMechanisms": [{"Name": "verified_email", "Priority": 1}]},
    "UserPoolTier": "ESSENTIALS", "DeletionProtection": "ACTIVE"}}
for g, d in (("SecLoopAdmin", "查看与更新配置"), ("SecLoopViewer", "只读")):
    R[f"Group{g}"] = {"Type": "AWS::Cognito::UserPoolGroup", "Properties": {"UserPoolId": ref("UserPool"), "GroupName": g, "Description": d}}
R["UserPoolDomain"] = {"Type": "AWS::Cognito::UserPoolDomain", "Properties": {"UserPoolId": ref("UserPool"), "Domain": sub("secloop-${AWS::AccountId}")}}
R["WebClient"] = {"Type": "AWS::Cognito::UserPoolClient", "Properties": {
    "UserPoolId": ref("UserPool"), "ClientName": "secloop-console-web", "GenerateSecret": False,
    "AllowedOAuthFlowsUserPoolClient": True, "AllowedOAuthFlows": ["code"], "AllowedOAuthScopes": ["openid", "email", "profile"],
    "SupportedIdentityProviders": ["COGNITO"], "CallbackURLs": [sub("https://${Distribution.DomainName}/")], "LogoutURLs": [sub("https://${Distribution.DomainName}/")],
    "ExplicitAuthFlows": ["ALLOW_REFRESH_TOKEN_AUTH"], "PreventUserExistenceErrors": "ENABLED", "EnableTokenRevocation": True,
    "AccessTokenValidity": 60, "IdTokenValidity": 60, "RefreshTokenValidity": 10,
    "TokenValidityUnits": {"AccessToken": "minutes", "IdToken": "minutes", "RefreshToken": "hours"}}}

# ---------------------------------------------------------------- CloudFormation service role: only what the main stack's resources need
# Actions come from the CloudFormation resource handlers of each resource type; resources are scoped to the stack's secloop-* names.
A = lambda arn: sub(arn.replace("{R}", "${AWS::Region}").replace("{A}", "${AWS::AccountId}"))   # noqa: E731
BOUNDARY_ARN = A("arn:aws:iam::{A}:policy/secloop-permissions-boundary")   # its own stack, deployed by deploy/deploy.sh only
OLD_BOUNDARY_ARN = A("arn:aws:iam::{A}:policy/secloop-role-boundary")        # earlier versions kept the boundary in the main stack
SECLOOP_ROLES = A("arn:aws:iam::{A}:role/secloop-*")
CFN_STATEMENTS = [
    # IAM roles: only secloop-* roles that carry the boundary; the boundary policy itself is read-only to this role
    {"Sid": "RolesWithBoundary", "Effect": "Allow", "Resource": SECLOOP_ROLES,
     "Action": ["iam:CreateRole", "iam:PutRolePolicy", "iam:PutRolePermissionsBoundary"],
     "Condition": {"StringEquals": {"iam:PermissionsBoundary": BOUNDARY_ARN}}},
    {"Sid": "RolesManagedPolicy", "Effect": "Allow", "Resource": SECLOOP_ROLES, "Action": ["iam:AttachRolePolicy"],
     "Condition": {"StringEquals": {"iam:PermissionsBoundary": BOUNDARY_ARN},
                   "ArnEquals": {"iam:PolicyARN": "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"}}},
    {"Sid": "RolesReadReduce", "Effect": "Allow", "Resource": SECLOOP_ROLES, "Action": [
        "iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies", "iam:TagRole", "iam:UntagRole",
        "iam:UpdateRole", "iam:UpdateRoleDescription", "iam:UpdateAssumeRolePolicy", "iam:DeleteRolePolicy", "iam:DetachRolePolicy", "iam:DeleteRole"]},
    {"Sid": "BoundaryRead", "Effect": "Allow", "Resource": BOUNDARY_ARN, "Action": ["iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyVersions", "iam:ListEntitiesForPolicy"]},
    # migration: the main stack of an earlier version owned the old boundary; removing it from the main stack deletes it (deleting cannot escalate)
    {"Sid": "OldBoundaryCleanup", "Effect": "Allow", "Resource": OLD_BOUNDARY_ARN, "Action": [
        "iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyVersions", "iam:ListEntitiesForPolicy", "iam:DeletePolicyVersion", "iam:DeletePolicy"]},
    {"Sid": "PassSecLoopRoles", "Effect": "Allow", "Action": "iam:PassRole", "Resource": SECLOOP_ROLES,
     "Condition": {"StringEquals": {"iam:PassedToService": ["lambda.amazonaws.com", "states.amazonaws.com", "events.amazonaws.com", "ssm.amazonaws.com"]}}},
    {"Sid": "PassConfigRole", "Effect": "Allow", "Action": "iam:PassRole", "Resource": A("arn:aws:iam::{A}:role/aws-service-role/config.amazonaws.com/*")},
    {"Sid": "ServiceLinkedRoles", "Effect": "Allow", "Action": ["iam:CreateServiceLinkedRole", "iam:GetRole"],
     "Resource": [A(f"arn:aws:iam::{{A}}:role/aws-service-role/{svc}/*") for svc in ("access-analyzer.amazonaws.com", "cloudtrail.amazonaws.com", "config.amazonaws.com", "guardduty.amazonaws.com", "malware-protection.guardduty.amazonaws.com")]},
    {"Sid": "Lambda", "Effect": "Allow", "Resource": A("arn:aws:lambda:{R}:{A}:function:secloop-*"), "Action": [
        "lambda:CreateFunction", "lambda:DeleteFunction", "lambda:GetFunction", "lambda:GetFunctionConfiguration", "lambda:UpdateFunctionCode",
        "lambda:UpdateFunctionConfiguration", "lambda:TagResource", "lambda:UntagResource", "lambda:ListTags", "lambda:PublishVersion",
        "lambda:PutFunctionConcurrency", "lambda:DeleteFunctionConcurrency", "lambda:GetFunctionCodeSigningConfig", "lambda:GetFunctionRecursionConfig",
        "lambda:PutFunctionRecursionConfig", "lambda:GetRuntimeManagementConfig", "lambda:PutRuntimeManagementConfig", "lambda:GetFunctionScalingConfig",
        "lambda:AddPermission", "lambda:RemovePermission", "lambda:GetPolicy", "lambda:InvokeFunction"]},
    {"Sid": "StepFunctions", "Effect": "Allow", "Resource": A("arn:aws:states:{R}:{A}:stateMachine:secloop-*"), "Action": [
        "states:CreateStateMachine", "states:DeleteStateMachine", "states:DescribeStateMachine", "states:UpdateStateMachine",
        "states:TagResource", "states:UntagResource", "states:ListTagsForResource"]},
    {"Sid": "EventBridge", "Effect": "Allow", "Resource": [A("arn:aws:events:{R}:{A}:rule/secloop-*"), A("arn:aws:events:{R}:{A}:event-bus/secloop-org")], "Action": [
        "events:PutRule", "events:DeleteRule", "events:DescribeRule", "events:EnableRule", "events:DisableRule", "events:PutTargets", "events:RemoveTargets",
        "events:ListTargetsByRule", "events:TagResource", "events:UntagResource", "events:ListTagsForResource",
        "events:CreateEventBus", "events:DeleteEventBus", "events:DescribeEventBus", "events:UpdateEventBus", "events:PutPermission", "events:RemovePermission"]},
    {"Sid": "Sns", "Effect": "Allow", "Resource": A("arn:aws:sns:{R}:{A}:secloop-*"), "Action": [
        "sns:CreateTopic", "sns:DeleteTopic", "sns:GetTopicAttributes", "sns:SetTopicAttributes", "sns:ListSubscriptionsByTopic", "sns:Subscribe",
        "sns:Unsubscribe", "sns:GetSubscriptionAttributes", "sns:SetSubscriptionAttributes", "sns:TagResource", "sns:UntagResource",
        "sns:ListTagsForResource", "sns:GetDataProtectionPolicy", "sns:PutDataProtectionPolicy"]},
    {"Sid": "Sqs", "Effect": "Allow", "Resource": A("arn:aws:sqs:{R}:{A}:secloop-*"), "Action": [
        "sqs:CreateQueue", "sqs:DeleteQueue", "sqs:GetQueueAttributes", "sqs:SetQueueAttributes", "sqs:GetQueueUrl", "sqs:TagQueue", "sqs:UntagQueue", "sqs:ListQueueTags"]},
    {"Sid": "DynamoDB", "Effect": "Allow", "Resource": A("arn:aws:dynamodb:{R}:{A}:table/secloop-*"), "Action": [
        "dynamodb:CreateTable", "dynamodb:DeleteTable", "dynamodb:DescribeTable", "dynamodb:UpdateTable", "dynamodb:DescribeTimeToLive", "dynamodb:UpdateTimeToLive",
        "dynamodb:DescribeContinuousBackups", "dynamodb:UpdateContinuousBackups", "dynamodb:DescribeContributorInsights", "dynamodb:UpdateContributorInsights",
        "dynamodb:DescribeKinesisStreamingDestination", "dynamodb:GetResourcePolicy", "dynamodb:TagResource", "dynamodb:UntagResource", "dynamodb:ListTagsOfResource"]},
    {"Sid": "S3Buckets", "Effect": "Allow", "Resource": "arn:aws:s3:::secloop-*", "Action": [
        "s3:CreateBucket", "s3:DeleteBucket", "s3:ListBucket", "s3:GetBucketPolicy", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy",
        "s3:GetBucketAcl", "s3:PutBucketAcl", "s3:GetBucketOwnershipControls", "s3:PutBucketOwnershipControls", "s3:GetBucketPublicAccessBlock", "s3:PutBucketPublicAccessBlock",
        "s3:GetEncryptionConfiguration", "s3:PutEncryptionConfiguration", "s3:GetBucketVersioning", "s3:PutBucketVersioning",
        "s3:GetLifecycleConfiguration", "s3:PutLifecycleConfiguration", "s3:GetBucketObjectLockConfiguration", "s3:PutBucketObjectLockConfiguration",
        "s3:GetBucketTagging", "s3:PutBucketTagging", "s3:GetBucketLogging", "s3:PutBucketLogging", "s3:GetBucketNotification", "s3:PutBucketNotification",
        "s3:GetBucketCORS", "s3:GetBucketWebsite", "s3:GetAccelerateConfiguration", "s3:GetAnalyticsConfiguration", "s3:GetIntelligentTieringConfiguration",
        "s3:GetInventoryConfiguration", "s3:GetMetricsConfiguration", "s3:GetReplicationConfiguration", "s3:GetBucketAbac", "s3:GetBucketMetadataTableConfiguration",
        "s3:ListTagsForResource", "s3:TagResource", "s3:UntagResource"]},
    {"Sid": "Logs", "Effect": "Allow", "Resource": [A("arn:aws:logs:{R}:{A}:log-group:/aws/lambda/secloop-*"), A("arn:aws:logs:{R}:{A}:log-group:/aws/lambda/secloop-*:*")], "Action": [
        "logs:CreateLogGroup", "logs:DeleteLogGroup", "logs:PutRetentionPolicy", "logs:DeleteRetentionPolicy", "logs:TagResource", "logs:UntagResource",
        "logs:ListTagsForResource", "logs:GetDataProtectionPolicy", "logs:DescribeIndexPolicies"]},
    {"Sid": "LogsDescribe", "Effect": "Allow", "Resource": A("arn:aws:logs:{R}:{A}:log-group:*"), "Action": ["logs:DescribeLogGroups"]},
    {"Sid": "AppConfig", "Effect": "Allow", "Resource": [A("arn:aws:appconfig:{R}:{A}:application/*"), A("arn:aws:appconfig:{R}:{A}:deploymentstrategy/*")], "Action": [
        "appconfig:CreateApplication", "appconfig:GetApplication", "appconfig:UpdateApplication", "appconfig:DeleteApplication",
        "appconfig:CreateEnvironment", "appconfig:GetEnvironment", "appconfig:UpdateEnvironment", "appconfig:DeleteEnvironment",
        "appconfig:CreateConfigurationProfile", "appconfig:GetConfigurationProfile", "appconfig:UpdateConfigurationProfile", "appconfig:DeleteConfigurationProfile",
        "appconfig:CreateHostedConfigurationVersion", "appconfig:GetHostedConfigurationVersion", "appconfig:DeleteHostedConfigurationVersion",
        "appconfig:StartDeployment", "appconfig:GetDeployment", "appconfig:StopDeployment", "appconfig:TagResource", "appconfig:UntagResource", "appconfig:ListTagsForResource"]},
    {"Sid": "AppConfigCreate", "Effect": "Allow", "Resource": "*", "Action": ["appconfig:CreateApplication"]},   # CreateApplication has no resource type in IAM
    {"Sid": "SsmDocuments", "Effect": "Allow", "Resource": A("arn:aws:ssm:{R}:{A}:document/SecLoop-*"), "Action": [
        "ssm:CreateDocument", "ssm:DeleteDocument", "ssm:DescribeDocument", "ssm:GetDocument", "ssm:UpdateDocument", "ssm:UpdateDocumentDefaultVersion",
        "ssm:AddTagsToResource", "ssm:RemoveTagsFromResource", "ssm:ListTagsForResource"]},
    {"Sid": "SecurityHub", "Effect": "Allow", "Resource": A("arn:aws:securityhub:{R}:{A}:hub/default"), "Action": [
        "securityhub:EnableSecurityHub", "securityhub:DescribeHub", "securityhub:UpdateSecurityHubConfiguration", "securityhub:TagResource",
        "securityhub:UntagResource", "securityhub:ListTagsForResource"]},
    # an organization trail created by a delegated administrator is owned by the management account
    {"Sid": "CloudTrail", "Effect": "Allow", "Resource": [A("arn:aws:cloudtrail:{R}:{A}:trail/secloop-*"), A("arn:aws:cloudtrail:{R}:*:trail/secloop-org-trail")], "Action": [
        "cloudtrail:CreateTrail", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail", "cloudtrail:GetTrail", "cloudtrail:GetTrailStatus", "cloudtrail:StartLogging",
        "cloudtrail:StopLogging", "cloudtrail:GetEventSelectors", "cloudtrail:PutEventSelectors", "cloudtrail:GetInsightSelectors", "cloudtrail:PutInsightSelectors",
        "cloudtrail:GetEventConfiguration", "cloudtrail:PutEventConfiguration", "cloudtrail:AddTags", "cloudtrail:RemoveTags", "cloudtrail:ListTags"]},
    # GuardDuty prerequisite: the stack only creates a detector when the Region has none (DeletionPolicy Retain: never deleted by the stack)
    {"Sid": "GuardDuty", "Effect": "Allow", "Resource": A("arn:aws:guardduty:{R}:{A}:detector/*"), "Action": [
        "guardduty:CreateDetector", "guardduty:GetDetector", "guardduty:UpdateDetector", "guardduty:TagResource", "guardduty:UntagResource",
        "guardduty:ListTagsForResource"]},
    {"Sid": "GuardDutyCreate", "Effect": "Allow", "Resource": "*", "Action": ["guardduty:CreateDetector", "guardduty:ListDetectors"]},   # no ARN before the detector exists
    {"Sid": "AccessAnalyzer", "Effect": "Allow", "Resource": A("arn:aws:access-analyzer:{R}:{A}:analyzer/secloop-*"), "Action": [
        "access-analyzer:CreateAnalyzer", "access-analyzer:DeleteAnalyzer", "access-analyzer:GetAnalyzer", "access-analyzer:UpdateAnalyzer",
        "access-analyzer:ListArchiveRules", "access-analyzer:CreateArchiveRule", "access-analyzer:UpdateArchiveRule", "access-analyzer:DeleteArchiveRule",
        "access-analyzer:TagResource", "access-analyzer:UntagResource"]},
    # a StackSet created by a delegated administrator belongs to the management account: the account part is "*" (name stays fixed)
    {"Sid": "StackSet", "Effect": "Allow", "Resource": [A("arn:aws:cloudformation:{R}:*:stackset/secloop-org-member:*"),
                                                       A("arn:aws:cloudformation:{R}:*:stackset-target/secloop-org-member:*"),
                                                       "arn:aws:cloudformation::*:stackset-target/secloop-org-member:*",   # instance ARNs carry no region
                                                       "arn:aws:cloudformation:*::type/resource/*"], "Action": [
        "cloudformation:CreateStackSet", "cloudformation:UpdateStackSet", "cloudformation:DeleteStackSet", "cloudformation:DescribeStackSet",
        "cloudformation:CreateStackInstances", "cloudformation:UpdateStackInstances", "cloudformation:DeleteStackInstances", "cloudformation:DescribeStackInstance",
        "cloudformation:ListStackInstances", "cloudformation:DescribeStackSetOperation", "cloudformation:ListStackSetOperationResults",
        "cloudformation:TagResource", "cloudformation:UntagResource"]},
    {"Sid": "OrgTrailServiceAccess", "Effect": "Allow", "Resource": "*", "Action": "organizations:EnableAWSServiceAccess",
     "Condition": {"StringEquals": {"organizations:ServicePrincipal": "cloudtrail.amazonaws.com"}}},
    # AWS Config: recorder writes only on the stack's recorder secloop-config; describing / listing recorders is read-only
    {"Sid": "ConfigRecorder", "Effect": "Allow", "Resource": A("arn:aws:config:{R}:{A}:configuration-recorder/secloop-config/*"), "Action": [
        "config:PutConfigurationRecorder", "config:DeleteConfigurationRecorder", "config:StartConfigurationRecorder"]},
    {"Sid": "ConfigRecorderRead", "Effect": "Allow", "Resource": A("arn:aws:config:{R}:{A}:configuration-recorder/*"), "Action": [
        "config:DescribeConfigurationRecorders", "config:DescribeConfigurationRecorderStatus", "config:ListTagsForResource"]},
    # delivery-channel writes have no resource type in IAM (cannot be scoped); the template only manages the channel secloop-config
    {"Sid": "ConfigDeliveryChannel", "Effect": "Allow", "Resource": "*", "Action": ["config:PutDeliveryChannel", "config:DeleteDeliveryChannel"]},
    # the console's own roles also match secloop-*: never let a stack update touch them
    {"Sid": "NotConsoleRoles", "Effect": "Deny", "Resource": A("arn:aws:iam::{A}:role/secloop-console-*"), "NotAction": ["iam:GetRole", "iam:ListRoleTags"]},
    # read-only actions that do not support resource-level permissions
    {"Sid": "NotResourceScoped", "Effect": "Allow", "Resource": "*", "Action": [
        "cloudformation:GetTemplateSummary", "cloudtrail:DescribeTrails", "access-analyzer:ListAnalyzers", "sns:ListTopics",
        "config:DescribeDeliveryChannels",
        "kms:DescribeKey", "kms:ListAliases",
        "organizations:DescribeOrganization", "organizations:ListAccounts", "organizations:ListRoots", "organizations:ListOrganizationalUnitsForParent",
        "organizations:ListAccountsForParent", "organizations:ListDelegatedAdministrators", "organizations:DescribeAccount",
        "organizations:ListAWSServiceAccessForOrganization"]},
]

# ---------------------------------------------------------------- roles
R["CfnRole"] = {"Type": "AWS::IAM::Role", "Properties": {"RoleName": "secloop-console-cfn",
    "Description": "CloudFormation service role used only when the console updates the main SecLoop stack",
    "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "cloudformation.amazonaws.com"},
                                 "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": ref("AWS::AccountId")}}}]},
    "ManagedPolicyArns": []}}   # filled below from CFN_STATEMENTS (too large for one inline policy)
R["ApiRole"] = {"Type": "AWS::IAM::Role", "Properties": {"RoleName": "secloop-console-api",
    "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]},
    "ManagedPolicyArns": ["arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"],
    "Policies": [{"PolicyName": "secloop-console", "PolicyDocument": {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["cloudformation:DescribeStacks", "cloudformation:DescribeStackEvents", "cloudformation:UpdateStack"], "Resource": MAIN_STACK_ARN},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": att("CfnRole", "Arn"), "Condition": {"StringEquals": {"iam:PassedToService": "cloudformation.amazonaws.com"}}},
        {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject"], "Resource": sub("arn:aws:s3:::${CodeBucket}/templates/*")},
        # public exposure page: read the latest scan, start a scan (SecLoopAdmin, checked in the API)
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": [sub("arn:aws:s3:::${CodeBucket}/exposure/latest.json"),
                                                                   sub("arn:aws:s3:::${CodeBucket}/org/standards.json")]},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": sub("arn:aws:lambda:${AWS::Region}:${AWS::AccountId}:function:secloop-exposure-scanner")},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": [sub("arn:aws:lambda:${AWS::Region}:${AWS::AccountId}:function:secloop-console-api"),
                                                                             sub("arn:aws:lambda:${AWS::Region}:${AWS::AccountId}:function:secloop-org-standards")]},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": sub("arn:aws:s3:::${CodeBucket}"), "Condition": {"StringLike": {"s3:prefix": "templates/*"}}},
        {"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": sub("arn:aws:s3:::${AuditBucket}/${AuditPrefix}*")},
        {"Effect": "Allow", "Action": ["appconfig:StartConfigurationSession", "appconfig:GetLatestConfiguration"],
         "Resource": sub("arn:aws:appconfig:${AWS::Region}:${AWS::AccountId}:application/*")},
        {"Effect": "Allow", "Action": ["securityhub:GetFindings"], "Resource": sub("arn:aws:securityhub:${AWS::Region}:${AWS::AccountId}:hub/default")},
        {"Effect": "Allow", "Action": ["dynamodb:Scan"], "Resource": sub("arn:aws:dynamodb:${AWS::Region}:${AWS::AccountId}:table/${IncidentsTable}")},
        {"Effect": "Allow", "Action": ["states:ListExecutions"], "Resource": sub("arn:aws:states:${AWS::Region}:${AWS::AccountId}:stateMachine:secloop-pipeline")},
        # organization mode (used only by POST /api/org, which checks the SecLoopAdmin group and that this is the management account)
        {"Effect": "Allow", "Action": ["organizations:DescribeOrganization", "organizations:ListAccounts", "organizations:ListRoots",
            "organizations:ListAWSServiceAccessForOrganization", "organizations:ListDelegatedAdministrators", "organizations:DescribeAccount",
            "organizations:ListDelegatedServicesForAccount", "cloudtrail:ListTrails",
            "securityhub:ListOrganizationAdminAccounts", "cloudformation:DescribeOrganizationsAccess", "cloudformation:ListStackInstances",
            "access-analyzer:ListAnalyzers", "cloudtrail:DescribeTrails"], "Resource": "*"},   # read-only
        {"Effect": "Allow", "Action": ["organizations:EnableAWSServiceAccess", "organizations:RegisterDelegatedAdministrator"], "Resource": "*",
         "Condition": {"StringEquals": {"organizations:ServicePrincipal": ["access-analyzer.amazonaws.com", "securityhub.amazonaws.com", "cloudtrail.amazonaws.com",
                                                                          "guardduty.amazonaws.com"]}}},
        # management-account deployment: make this account the GuardDuty administrator (no resource type in IAM)
        {"Effect": "Allow", "Action": "guardduty:EnableOrganizationAdminAccount", "Resource": "*"},
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketPolicy"], "Resource": sub("arn:aws:s3:::secloop-org-trail-${AWS::AccountId}-${AWS::Region}")},   # reuse the retained trail bucket / policy
        {"Effect": "Allow", "Action": ["guardduty:ListDetectors", "guardduty:ListOrganizationAdminAccounts",
                                       "ce:GetCostAndUsage", "ce:GetCostForecast"], "Resource": "*"},   # read-only; no resource type in IAM
        {"Effect": "Allow", "Action": ["guardduty:CreateMembers", "guardduty:ListMembers", "guardduty:UpdateOrganizationConfiguration",
                                       "guardduty:DescribeOrganizationConfiguration", "guardduty:DisassociateMembers", "guardduty:DeleteMembers"],
         "Resource": sub("arn:aws:guardduty:${AWS::Region}:${AWS::AccountId}:detector/*")},
        {"Effect": "Allow", "Action": ["securityhub:EnableOrganizationAdminAccount", "securityhub:DescribeOrganizationConfiguration",
            "securityhub:UpdateOrganizationConfiguration", "securityhub:CreateMembers", "securityhub:ListMembers",
            "securityhub:DisassociateMembers", "securityhub:DeleteMembers"],
         "Resource": sub("arn:aws:securityhub:${AWS::Region}:${AWS::AccountId}:hub/default")},
        # trusted access for StackSets; ActivateOrganizationsAccess has no resource type in IAM
        {"Effect": "Allow", "Action": "cloudformation:ActivateOrganizationsAccess", "Resource": "*"},
        {"Effect": "Allow", "Action": "iam:GetRole", "Resource": [sub("arn:aws:iam::${AWS::AccountId}:role/aws-service-role/*"),
                                                                   sub("arn:aws:iam::${AWS::AccountId}:role/AWSServiceRoleFor*")]},
        {"Effect": "Allow", "Action": "iam:CreateServiceLinkedRole", "Resource": [sub(f"arn:aws:iam::${{AWS::AccountId}}:role/aws-service-role/{svc}/*") for svc in (
            "stacksets.cloudformation.amazonaws.com", "member.org.stacksets.cloudformation.amazonaws.com", "securityhub.amazonaws.com", "access-analyzer.amazonaws.com",
            "guardduty.amazonaws.com")]}]}}]}}
# CloudFormation reads the template object with the caller's credentials; the service role also needs the code package
CFN_STATEMENTS.append({"Sid": "CodePackage", "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": sub("arn:aws:s3:::${CodeBucket}/*")})
_chunks = [[]]
for _st in CFN_STATEMENTS:   # managed policies are limited to 6,144 characters each
    if _chunks[-1] and len(json.dumps(_chunks[-1] + [_st], separators=(",", ":"))) > 5000:
        _chunks.append([])
    _chunks[-1].append(_st)
for _i, _c in enumerate(_chunks, 1):
    R[f"CfnPolicy{_i}"] = {"Type": "AWS::IAM::ManagedPolicy", "Properties": {"ManagedPolicyName": f"secloop-console-cfn-{_i}",
        "Description": "SecLoop console: CloudFormation service role permissions for the main SecLoop stack",
        "PolicyDocument": {"Version": "2012-10-17", "Statement": _c}}}
    R["CfnRole"]["Properties"]["ManagedPolicyArns"].append(ref(f"CfnPolicy{_i}"))

# ---------------------------------------------------------------- API: HTTP API, JWT authorizer on every route
R["ApiFn"] = {"Type": "AWS::Lambda::Function", "Properties": {
    "FunctionName": "secloop-console-api", "Runtime": "python3.13", "Handler": "handlers.console_api", "Timeout": 300, "MemorySize": 512,   # API requests are cut at 30 s by API Gateway; the async organization task uses the rest
    "Role": att("ApiRole", "Arn"), "Code": {"S3Bucket": ref("CodeBucket"), "S3Key": ref("CodeKey")},
    "Environment": {"Variables": {"MAIN_STACK": MAIN_STACK, "CFN_ROLE_ARN": att("CfnRole", "Arn"), "ACCOUNT_ID": ref("AWS::AccountId"),
                                  "AUDIT_BUCKET": ref("AuditBucket"), "AUDIT_PREFIX": ref("AuditPrefix"), "INCIDENTS_TABLE": ref("IncidentsTable"),
                                  "ARTIFACTS_BUCKET": ref("CodeBucket")}}}}
R["ApiFnLogs"] = {"Type": "AWS::Logs::LogGroup", "DeletionPolicy": "Delete", "Properties": {"LogGroupName": "/aws/lambda/secloop-console-api", "RetentionInDays": 30}}
R["Api"] = {"Type": "AWS::ApiGatewayV2::Api", "Properties": {"Name": "secloop-console", "ProtocolType": "HTTP"}}
R["ApiAuthorizer"] = {"Type": "AWS::ApiGatewayV2::Authorizer", "Properties": {
    "ApiId": ref("Api"), "Name": "cognito", "AuthorizerType": "JWT", "IdentitySource": ["$request.header.Authorization"],
    "JwtConfiguration": {"Issuer": sub("https://cognito-idp.${AWS::Region}.amazonaws.com/${UserPool}"), "Audience": [ref("WebClient")]}}}
R["ApiIntegration"] = {"Type": "AWS::ApiGatewayV2::Integration", "Properties": {
    "ApiId": ref("Api"), "IntegrationType": "AWS_PROXY", "IntegrationUri": att("ApiFn", "Arn"), "PayloadFormatVersion": "2.0", "TimeoutInMillis": 30000}}
for m in ("GET", "POST"):
    R[f"Route{m}"] = {"Type": "AWS::ApiGatewayV2::Route", "Properties": {
        "ApiId": ref("Api"), "RouteKey": f"{m} /api/{{proxy+}}", "AuthorizationType": "JWT", "AuthorizerId": ref("ApiAuthorizer"),
        "Target": sub("integrations/${ApiIntegration}")}}
R["ApiStage"] = {"Type": "AWS::ApiGatewayV2::Stage", "Properties": {"ApiId": ref("Api"), "StageName": "$default", "AutoDeploy": True,
                 "DefaultRouteSettings": {"ThrottlingBurstLimit": 20, "ThrottlingRateLimit": 10}}}
R["ApiPermission"] = {"Type": "AWS::Lambda::Permission", "Properties": {"FunctionName": ref("ApiFn"), "Action": "lambda:InvokeFunction",
                      "Principal": "apigateway.amazonaws.com", "SourceArn": sub("arn:aws:execute-api:${AWS::Region}:${AWS::AccountId}:${Api}/*/*/api/*")}}

O.update({
    "ConsoleUrl": {"Value": sub("https://${Distribution.DomainName}/")}, "DashboardUrl": {"Value": sub("https://${Distribution.DomainName}/#/dashboard")},
    "SiteBucket": {"Value": ref("SiteBucket")}, "DistributionId": {"Value": ref("Distribution")},
    "UserPoolId": {"Value": ref("UserPool")}, "WebClientId": {"Value": ref("WebClient")},
    "CognitoDomain": {"Value": sub("secloop-${AWS::AccountId}.auth.${AWS::Region}.amazoncognito.com")},
    "ApiEndpoint": {"Value": att("Api", "ApiEndpoint")},
})
tpl = {"AWSTemplateFormatVersion": "2010-09-09", "Description": f"SecLoop hosted console (updates stack {MAIN_STACK})",
       "Parameters": P, "Resources": R, "Outputs": O}
json.dump(tpl, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print(f"console template: {len(R)} resources -> {OUT}")
