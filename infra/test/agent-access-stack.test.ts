import * as assert from 'node:assert/strict';
import { test } from 'node:test';
import * as cdk from 'aws-cdk-lib';
import { Match, Template } from 'aws-cdk-lib/assertions';
import { AgentAccessStack } from '../lib/agent-access-stack.js';

function synthStack(overrides: Partial<ConstructorParameters<typeof AgentAccessStack>[2]> = {}): Template {
  const app = new cdk.App();
  const stack = new AgentAccessStack(app, 'TestAgentAccessStack', {
    env: { account: '000000000000', region: 'us-east-1' },
    imageDigest: 'sha256:' + 'a'.repeat(64),
    ecsReleaseRevision: 'e'.repeat(40),
    ecsMinimum: '0.1.4',
    artifactKey: 'releases/' + 'b'.repeat(40) + '.zip',
    artifactSha256: 'c'.repeat(64),
    releaseRevision: 'b'.repeat(40),
    minimum: '0.3.0',
    ...overrides,
  });
  return Template.fromStack(stack);
}

test('ECS task definition uses ARM64, production env, SSM SecureString secrets, and no --dev-auth', () => {
  const template = synthStack();

  template.hasResource('AWS::ECS::TaskDefinition', { UpdateReplacePolicy: 'Retain' });
  template.hasResourceProperties('AWS::ECS::TaskDefinition', {
    RequiresCompatibilities: ['FARGATE'],
    Cpu: '256',
    Memory: '512',
    RuntimePlatform: {
      CpuArchitecture: 'ARM64',
      OperatingSystemFamily: 'LINUX',
    },
    ContainerDefinitions: [
      Match.objectLike({
        PortMappings: [
          Match.objectLike({
            ContainerPort: 8080,
            Protocol: 'tcp',
          }),
        ],
        Environment: Match.arrayWith([
          { Name: 'RELAY_ENV', Value: 'production' },
          { Name: 'RELEASE_REVISION', Value: 'e'.repeat(40) },
          { Name: 'MIN_CLI_VERSION', Value: '0.1.4' },
          { Name: 'RELAY_DYNAMODB_TABLE', Value: Match.anyValue() },
          { Name: 'PORT', Value: '8080' },
          { Name: 'APPLE_BUNDLE_ID', Value: 'com.conncastle.agentaccess' },
          { Name: 'APPLE_PRODUCT_ID', Value: 'com.conncastle.agentaccess.pro.yearly' },
        ]),
        Secrets: Match.arrayWith([
          { Name: 'APNS_PRIVATE_KEY_P8', ValueFrom: Match.anyValue() },
          { Name: 'APNS_KEY_ID', ValueFrom: Match.anyValue() },
          { Name: 'APPLE_TEAM_ID', ValueFrom: Match.anyValue() },
          { Name: 'APPSTORE_PRIVATE_KEY_P8', ValueFrom: Match.anyValue() },
          { Name: 'APPSTORE_KEY_ID', ValueFrom: Match.anyValue() },
          { Name: 'APPSTORE_ISSUER_ID', ValueFrom: Match.anyValue() },
          { Name: 'SIWA_PRIVATE_KEY_P8', ValueFrom: Match.anyValue() },
          { Name: 'SIWA_KEY_ID', ValueFrom: Match.anyValue() },
        ]),
      }),
    ],
  });

  const serialized = JSON.stringify(template.toJSON());
  assert.equal(serialized.includes('--dev-auth'), false, 'template must never contain --dev-auth');
  assert.equal(serialized.includes('scratch:latest'), false, 'template must never fall back to scratch:latest');
  assert.ok(serialized.includes('agent-access-relay@sha256:' + 'a'.repeat(64)));

  // Verify all 8 SSM parameter paths are referenced in parameters or IAM policy.
  const expectedSsmPaths = [
    '/agent-access/prod/apns-key-p8',
    '/agent-access/prod/apns-key-id',
    '/agent-access/prod/apple-team-id',
    '/agent-access/prod/appstore-key-p8',
    '/agent-access/prod/appstore-key-id',
    '/agent-access/prod/appstore-issuer-id',
    '/agent-access/prod/siwa-key-p8',
    '/agent-access/prod/siwa-key-id',
  ];
  for (const ssmPath of expectedSsmPaths) {
    assert.equal(
      serialized.includes(ssmPath),
      true,
      `expected synthesized template to reference SSM parameter ${ssmPath}`,
    );
  }
});

test('ECS cluster enables enhanced Container Insights and service deploys single task with 0%/100% healthy percent', () => {
  const template = synthStack();

  template.hasResourceProperties('AWS::ECS::Cluster', {
    ClusterSettings: Match.arrayWith([
      { Name: 'containerInsights', Value: 'enhanced' },
    ]),
  });

  template.hasResourceProperties('AWS::ECS::Service', {
    DesiredCount: 1,
    LaunchType: 'FARGATE',
    DeploymentConfiguration: {
      MinimumHealthyPercent: 0,
      MaximumPercent: 100,
      DeploymentCircuitBreaker: {
        Enable: true,
        Rollback: true,
      },
    },
  });
});

test('DynamoDB table uses PAY_PER_REQUEST, TTL on ttl, PITR, pk/sk, and GSIs', () => {
  const template = synthStack();

  template.hasResourceProperties('AWS::DynamoDB::Table', {
    BillingMode: 'PAY_PER_REQUEST',
    TimeToLiveSpecification: {
      AttributeName: 'ttl',
      Enabled: true,
    },
    PointInTimeRecoverySpecification: {
      PointInTimeRecoveryEnabled: true,
    },
    KeySchema: [
      { AttributeName: 'pk', KeyType: 'HASH' },
      { AttributeName: 'sk', KeyType: 'RANGE' },
    ],
    GlobalSecondaryIndexes: Match.arrayWith([
      Match.objectLike({
        IndexName: 'GSI1',
        KeySchema: [
          { AttributeName: 'gsi1_pk', KeyType: 'HASH' },
          { AttributeName: 'gsi1_sk', KeyType: 'RANGE' },
        ],
      }),
      Match.objectLike({
        IndexName: 'GSI2',
        KeySchema: [
          { AttributeName: 'gsi2_pk', KeyType: 'HASH' },
          { AttributeName: 'gsi2_sk', KeyType: 'RANGE' },
        ],
      }),
      Match.objectLike({
        IndexName: 'GSI3',
        KeySchema: [
          { AttributeName: 'gsi3_pk', KeyType: 'HASH' },
          { AttributeName: 'gsi3_sk', KeyType: 'RANGE' },
        ],
      }),
    ]),
  });
});

test('ALB exposes HTTPS :443, HTTP :80 redirect, 300s idle timeout, and /healthz check', () => {
  const template = synthStack();

  template.hasResourceProperties('AWS::ElasticLoadBalancingV2::LoadBalancer', {
    Scheme: 'internet-facing',
    Type: 'application',
    LoadBalancerAttributes: Match.arrayWith([
      { Key: 'idle_timeout.timeout_seconds', Value: '300' },
    ]),
  });

  template.hasResourceProperties('AWS::ElasticLoadBalancingV2::Listener', {
    Port: 443,
    Protocol: 'HTTPS',
  });

  template.hasResourceProperties('AWS::ElasticLoadBalancingV2::Listener', {
    Port: 80,
    Protocol: 'HTTP',
    DefaultActions: [
      Match.objectLike({
        Type: 'redirect',
        RedirectConfig: Match.objectLike({
          Port: '443',
          Protocol: 'HTTPS',
          StatusCode: 'HTTP_301',
        }),
      }),
    ],
  });

  template.hasResourceProperties('AWS::ElasticLoadBalancingV2::TargetGroup', {
    Port: 8080,
    Protocol: 'HTTP',
    TargetType: 'ip',
    HealthCheckPath: '/healthz',
    HealthCheckProtocol: 'HTTP',
  });
});

test('CloudWatch LogGroup, MetricFilters, SNS AlertTopic, and Alarms are configured', () => {
  const template = synthStack();

  template.hasResourceProperties('AWS::Logs::LogGroup', {
    LogGroupName: '/ecs/agent-access-relay',
    RetentionInDays: 30,
  });

  template.hasResourceProperties('AWS::SNS::Topic', {
    DisplayName: 'Agent Access Relay Alerts',
  });

  const alertTopicAction = [
    {
      Ref: Match.stringLikeRegexp('^AlertTopic'),
    },
  ];

  // ECS running task count < 1 (missing data breaching)
  template.hasResourceProperties('AWS::CloudWatch::Alarm', {
    Namespace: 'ECS/ContainerInsights',
    MetricName: 'RunningTaskCount',
    Dimensions: Match.arrayWith([
      {
        Name: 'ClusterName',
        Value: { Ref: Match.stringLikeRegexp('^RelayCluster') },
      },
      {
        Name: 'ServiceName',
        Value: { 'Fn::GetAtt': [Match.stringLikeRegexp('^RelayService'), 'Name'] },
      },
    ]),
    Statistic: 'Minimum',
    Threshold: 1,
    ComparisonOperator: 'LessThanThreshold',
    TreatMissingData: 'breaching',
    AlarmActions: alertTopicAction,
  });

  // ALB 5xx >= 5
  template.hasResourceProperties('AWS::CloudWatch::Alarm', {
    Namespace: 'AWS/ApplicationELB',
    MetricName: 'HTTPCode_ELB_5XX_Count',
    Threshold: 5,
    ComparisonOperator: 'GreaterThanOrEqualToThreshold',
    AlarmActions: alertTopicAction,
  });
  template.hasResourceProperties('AWS::CloudWatch::Alarm', {
    Namespace: 'AWS/ApplicationELB',
    MetricName: 'HTTPCode_Target_5XX_Count',
    Threshold: 5,
    ComparisonOperator: 'GreaterThanOrEqualToThreshold',
    AlarmActions: alertTopicAction,
  });

  // DynamoDB read/write throttling >= 1
  template.hasResourceProperties('AWS::CloudWatch::Alarm', {
    Namespace: 'AWS/DynamoDB',
    MetricName: 'ReadThrottleEvents',
    Threshold: 1,
    ComparisonOperator: 'GreaterThanOrEqualToThreshold',
    AlarmActions: alertTopicAction,
  });
  template.hasResourceProperties('AWS::CloudWatch::Alarm', {
    Namespace: 'AWS/DynamoDB',
    MetricName: 'WriteThrottleEvents',
    Threshold: 1,
    ComparisonOperator: 'GreaterThanOrEqualToThreshold',
    AlarmActions: alertTopicAction,
  });

  // MetricFilters + Alarms for apns_error and apple_verify_error (>= 3 in 5m)
  template.hasResourceProperties('AWS::Logs::MetricFilter', {
    FilterPattern: '{ $.event = "apns_error" }',
    MetricTransformations: [
      Match.objectLike({
        MetricNamespace: 'AgentAccess/Relay',
        MetricName: 'ApnsErrorCount',
        MetricValue: '1',
      }),
    ],
  });
  template.hasResourceProperties('AWS::CloudWatch::Alarm', {
    Namespace: 'AgentAccess/Relay',
    MetricName: 'ApnsErrorCount',
    Period: 300,
    Threshold: 3,
    ComparisonOperator: 'GreaterThanOrEqualToThreshold',
    AlarmActions: alertTopicAction,
  });

  template.hasResourceProperties('AWS::Logs::MetricFilter', {
    FilterPattern: '{ $.event = "apple_verify_error" }',
    MetricTransformations: [
      Match.objectLike({
        MetricNamespace: 'AgentAccess/Relay',
        MetricName: 'AppleVerifyErrorCount',
        MetricValue: '1',
      }),
    ],
  });
  template.hasResourceProperties('AWS::CloudWatch::Alarm', {
    Namespace: 'AgentAccess/Relay',
    MetricName: 'AppleVerifyErrorCount',
    Period: 300,
    Threshold: 3,
    ComparisonOperator: 'GreaterThanOrEqualToThreshold',
    AlarmActions: alertTopicAction,
  });

  // Existing 7 ECS/ALB/DDB/ECS-log alarms + 5 additive Phase 1 serverless alarms = 12.
  template.resourceCountIs('AWS::CloudWatch::Alarm', 12);
});

test('Phase 1 preserves RelayTable logical ID and adds ARM64 Lambda, immutable version, and live alias with no VPC', () => {
  const template = synthStack();
  const json = template.toJSON();

  // Existing RelayTable logical ID must stay intact to guarantee zero table replacement.
  const tableLogicalIds = Object.keys(json.Resources).filter(
    (k) => json.Resources[k].Type === 'AWS::DynamoDB::Table',
  );
  assert.equal(tableLogicalIds.length, 1);
  assert.ok(tableLogicalIds[0].startsWith('RelayTable'), `expected RelayTable logical ID, got ${tableLogicalIds[0]}`);

  // Single ARM64 provided.al2023 Go Lambda with 256 MB, 30s timeout, pinned artifact, no VPC.
  template.hasResourceProperties('AWS::Lambda::Function', {
    Runtime: 'provided.al2023',
    Architectures: ['arm64'],
    Handler: 'bootstrap',
    MemorySize: 256,
    Timeout: 30,
    Code: {
      S3Bucket: { Ref: Match.stringLikeRegexp('^RelayArtifactBucket') },
      S3Key: 'releases/' + 'b'.repeat(40) + '.zip',
    },
    Environment: {
      Variables: Match.objectLike({
        RELAY_ENV: 'production',
        RELEASE_REVISION: 'b'.repeat(40),
        MIN_CLI_VERSION: '0.3.0',
        RELAY_ARTIFACT_KEY: 'releases/' + 'b'.repeat(40) + '.zip',
        RELAY_ARTIFACT_SHA256: 'c'.repeat(64),
        RELAY_DYNAMODB_TABLE: { Ref: Match.stringLikeRegexp('^RelayTable') },
        RELAY_BLOB_BUCKET: { Ref: Match.stringLikeRegexp('^RelayBlobBucket') },
        SSM_PARAM_PREFIX: '/agent-access/prod',
        APPLE_BUNDLE_ID: 'com.conncastle.agentaccess',
        APPLE_PRODUCT_ID: 'com.conncastle.agentaccess.pro.yearly',
      }),
    },
    VpcConfig: Match.absent(),
  });

  const expectedCodeSha256 = Buffer.from('c'.repeat(64), 'hex').toString('base64');
  const expectedDesc = `cdk rev:${'b'.repeat(40)} min:0.3.0 sha256:${'c'.repeat(64)}`;
  template.hasResource('AWS::Lambda::Version', {
    DeletionPolicy: 'Retain',
    UpdateReplacePolicy: 'Retain',
    Properties: {
      CodeSha256: expectedCodeSha256,
      Description: expectedDesc,
    },
  });
  template.hasResourceProperties('AWS::Lambda::Alias', {
    Name: 'live',
    FunctionName: { Ref: Match.stringLikeRegexp('^RelayFunction') },
  });

  // Both AcmCertificateArn (existing ALB) and ServerlessAcmCertificateArn (api + ws) exist.
  assert.ok(json.Parameters?.AcmCertificateArn, 'existing AcmCertificateArn parameter must be preserved');
  assert.ok(json.Parameters?.ServerlessAcmCertificateArn, 'ServerlessAcmCertificateArn parameter must exist');
});

test('Lambda-only pin or floor change leaves legacy ECS task definition and service untouched and updates Lambda Version description', () => {
  const before = synthStack({
    artifactKey: 'releases/' + 'b'.repeat(40) + '.zip',
    artifactSha256: 'c'.repeat(64),
    releaseRevision: 'b'.repeat(40),
    minimum: '',
  }).toJSON();
  const after = synthStack({
    artifactKey: 'releases/' + 'f'.repeat(40) + '.zip',
    artifactSha256: 'd'.repeat(64),
    releaseRevision: 'f'.repeat(40),
    minimum: '0.2.0',
  }).toJSON();

  const extractByType = (doc: Record<string, any>, type: string) =>
    Object.fromEntries(Object.entries(doc.Resources).filter(([, r]: [string, any]) => r.Type === type));

  assert.deepEqual(extractByType(before, 'AWS::ECS::TaskDefinition'), extractByType(after, 'AWS::ECS::TaskDefinition'));
  assert.deepEqual(extractByType(before, 'AWS::ECS::Service'), extractByType(after, 'AWS::ECS::Service'));

  // Floor-only change with same artifact still changes both Function.Description and Version.Description.
  const floorOnly = synthStack({
    artifactKey: 'releases/' + 'b'.repeat(40) + '.zip',
    artifactSha256: 'c'.repeat(64),
    releaseRevision: 'b'.repeat(40),
    minimum: '0.2.0',
  }).toJSON();
  const beforeVer: any = Object.values(extractByType(before, 'AWS::Lambda::Version'))[0];
  const floorVer: any = Object.values(extractByType(floorOnly, 'AWS::Lambda::Version'))[0];
  assert.notEqual(beforeVer.Properties.Description, floorVer.Properties.Description);
  assert.ok(floorVer.Properties.Description.includes('min:0.2.0'));
});

test('bootstrapBucketsOnly stages RelayArtifactBucket and RelayBlobBucket before RelayFunction creation', () => {
  const template = synthStack({
    bootstrapBucketsOnly: true,
    artifactKey: undefined,
    artifactSha256: undefined,
    releaseRevision: undefined,
    minimum: undefined,
  });

  template.resourceCountIs('AWS::S3::Bucket', 2);
  template.resourceCountIs('AWS::Lambda::Function', 0);
  template.resourceCountIs('AWS::ApiGatewayV2::Api', 0);
  template.resourceCountIs('AWS::StepFunctions::StateMachine', 0);
  template.resourceCountIs('AWS::DynamoDB::Table', 1);
  template.resourceCountIs('AWS::ECS::Service', 1);
  template.hasOutput('RelayArtifactBucketName', {});
  template.hasOutput('RelayBlobBucketName', {});
});

test('Phase 1 adds encrypted S3 blob & artifact buckets, HTTP & WS APIs with custom domains, and 2-state TimerMachine', () => {
  const template = synthStack();

  // RelayBlobBucket: SSE-S3, BlockPublicAccess, 1-day lifecycle expiration.
  template.hasResourceProperties('AWS::S3::Bucket', {
    BucketEncryption: {
      ServerSideEncryptionConfiguration: [
        { ServerSideEncryptionByDefault: { SSEAlgorithm: 'AES256' } },
      ],
    },
    PublicAccessBlockConfiguration: {
      BlockPublicAcls: true,
      BlockPublicPolicy: true,
      IgnorePublicAcls: true,
      RestrictPublicBuckets: true,
    },
    LifecycleConfiguration: {
      Rules: Match.arrayWith([
        Match.objectLike({
          Id: 'ExpireE2EEBlobsAfter1Day',
          Status: 'Enabled',
          ExpirationInDays: 1,
        }),
      ]),
    },
  });

  // RelayArtifactBucket: versioned, SSE-S3, BlockPublicAccess.
  template.hasResourceProperties('AWS::S3::Bucket', {
    VersioningConfiguration: { Status: 'Enabled' },
    BucketEncryption: {
      ServerSideEncryptionConfiguration: [
        { ServerSideEncryptionByDefault: { SSEAlgorithm: 'AES256' } },
      ],
    },
    PublicAccessBlockConfiguration: {
      BlockPublicAcls: true,
      BlockPublicPolicy: true,
      IgnorePublicAcls: true,
      RestrictPublicBuckets: true,
    },
  });

  // HTTP API (api.agent-access.dev) + WebSocket API (ws.agent-access.dev) with data-trace OFF.
  template.hasResourceProperties('AWS::ApiGatewayV2::Api', {
    Name: 'agent-access-http',
    ProtocolType: 'HTTP',
  });
  template.hasResourceProperties('AWS::ApiGatewayV2::Api', {
    Name: 'agent-access-ws',
    ProtocolType: 'WEBSOCKET',
  });
  template.hasResourceProperties('AWS::ApiGatewayV2::DomainName', {
    DomainName: 'api.agent-access.dev',
  });
  template.hasResourceProperties('AWS::ApiGatewayV2::DomainName', {
    DomainName: 'ws.agent-access.dev',
  });
  template.hasResourceProperties('AWS::ApiGatewayV2::Stage', {
    StageName: 'prod',
    AutoDeploy: true,
    DefaultRouteSettings: {
      DataTraceEnabled: false,
      LoggingLevel: 'OFF',
    },
  });
  for (const routeKey of ['$connect', '$default', '$disconnect']) {
    template.hasResourceProperties('AWS::ApiGatewayV2::Route', {
      RouteKey: routeKey,
    });
  }

  // 2-state Standard Step Functions TimerMachine.
  template.hasResourceProperties('AWS::StepFunctions::StateMachine', {
    StateMachineName: 'agent-access-relay-timer',
    StateMachineType: 'STANDARD',
  });

  // Serverless LogGroup + Lambda/SFN/APNs/AppleVerify alarms routed to AlertTopic.
  template.hasResourceProperties('AWS::Logs::LogGroup', {
    LogGroupName: '/aws/lambda/agent-access-relay',
    RetentionInDays: 30,
  });

  const alertTopicAction = [{ Ref: Match.stringLikeRegexp('^AlertTopic') }];
  template.hasResourceProperties('AWS::CloudWatch::Alarm', {
    Namespace: 'AWS/Lambda',
    MetricName: 'Errors',
    Threshold: 3,
    AlarmActions: alertTopicAction,
  });
  template.hasResourceProperties('AWS::CloudWatch::Alarm', {
    Namespace: 'AWS/Lambda',
    MetricName: 'Throttles',
    Threshold: 1,
    AlarmActions: alertTopicAction,
  });
  template.hasResourceProperties('AWS::CloudWatch::Alarm', {
    Namespace: 'AWS/States',
    MetricName: 'ExecutionsFailed',
    Threshold: 1,
    AlarmActions: alertTopicAction,
  });
  template.hasResourceProperties('AWS::CloudWatch::Alarm', {
    Namespace: 'AgentAccess/ServerlessRelay',
    MetricName: 'ApnsErrorCount',
    Threshold: 3,
    AlarmActions: alertTopicAction,
  });
  template.hasResourceProperties('AWS::CloudWatch::Alarm', {
    Namespace: 'AgentAccess/ServerlessRelay',
    MetricName: 'AppleVerifyErrorCount',
    Threshold: 3,
    AlarmActions: alertTopicAction,
  });
});

test('RelayFunction IAM policy grants least-privilege ManageConnections, SFN StartExecution, and exact SSM paths', () => {
  const template = synthStack();
  const sfnArn = {
    'Fn::Join': ['', ['arn:', { Ref: 'AWS::Partition' }, ':states:us-east-1:000000000000:stateMachine:agent-access-relay-timer']],
  };
  const ssmArn = (name: string) => ({
    'Fn::Join': ['', ['arn:', { Ref: 'AWS::Partition' }, `:ssm:us-east-1:000000000000:parameter/${name}`]],
  });
  template.hasResourceProperties('AWS::IAM::Policy', {
    PolicyDocument: {
      Statement: Match.arrayWith([
        Match.objectLike({
          Action: 'execute-api:ManageConnections',
          Effect: 'Allow',
        }),
        Match.objectLike({
          Action: 'states:StartExecution',
          Effect: 'Allow',
          Resource: sfnArn,
        }),
        Match.objectLike({
          Action: ['ssm:GetParameters', 'ssm:GetParameter'],
          Effect: 'Allow',
          Resource: Match.arrayWith([
            ssmArn('agent-access/prod/apns-key-p8'),
            ssmArn('agent-access/prod/appstore-key-p8'),
            ssmArn('agent-access/prod/siwa-key-p8'),
          ]),
        }),
      ]),
    },
  });
});
