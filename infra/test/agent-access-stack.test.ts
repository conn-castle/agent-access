import * as assert from 'node:assert/strict';
import { test } from 'node:test';
import * as cdk from 'aws-cdk-lib';
import { Match, Template } from 'aws-cdk-lib/assertions';
import { AgentAccessStack } from '../lib/agent-access-stack.js';

function synthStack(overrides: Partial<ConstructorParameters<typeof AgentAccessStack>[2]> = {}): Template {
  const app = new cdk.App();
  const stack = new AgentAccessStack(app, 'TestAgentAccessStack', {
    env: { account: '000000000000', region: 'us-east-1' },
    artifactKey: 'releases/' + 'b'.repeat(40) + '.zip',
    artifactSha256: 'c'.repeat(64),
    releaseRevision: 'b'.repeat(40),
    minimum: '0.3.0',
    ...overrides,
  });
  return Template.fromStack(stack);
}

test('synthesized stack is 100% serverless with zero legacy ECS, VPC, ALB, or legacy outputs/params', () => {
  const template = synthStack();
  const json = template.toJSON();
  const resourceTypes = Object.values(json.Resources).map((r: any) => String(r.Type));

  for (const forbiddenPrefix of ['AWS::ECS::', 'AWS::EC2::', 'AWS::ElasticLoadBalancingV2::']) {
    assert.deepEqual(
      resourceTypes.filter((t) => t.startsWith(forbiddenPrefix)),
      [],
      `template must contain zero ${forbiddenPrefix}* resources`,
    );
  }
  template.resourceCountIs('AWS::Lambda::Function', 1);
  template.resourceCountIs('AWS::Logs::LogGroup', 1);

  assert.equal(json.Parameters?.AcmCertificateArn, undefined, 'legacy AcmCertificateArn parameter must be removed');
  assert.ok(json.Parameters?.ServerlessAcmCertificateArn, 'ServerlessAcmCertificateArn parameter must be preserved');

  const expectedOutputs = [
    'AlertTopicArn',
    'DynamoTableName',
    'RelayArtifactBucketName',
    'RelayBlobBucketName',
    'RelayFunctionAliasArn',
    'RelayFunctionName',
    'ServerlessHttpApiCustomDomainTarget',
    'ServerlessHttpApiUrl',
    'ServerlessLogGroupName',
    'ServerlessWebSocketApiCustomDomainTarget',
    'ServerlessWebSocketApiUrl',
    'TimerMachineArn',
  ];
  assert.deepEqual(Object.keys(json.Outputs ?? {}).sort(), expectedOutputs);

  const serialized = JSON.stringify(json);
  assert.equal(serialized.includes('--dev-auth'), false, 'template must never contain --dev-auth');
  assert.equal(serialized.includes('/ecs/agent-access-relay'), false, 'legacy ECS log group must be removed');
});

test('preserves RelayTable, encrypted S3 buckets, and serverless log group with Retain policies', () => {
  const template = synthStack();
  const json = template.toJSON();

  const tableIds = Object.keys(json.Resources).filter((k) => json.Resources[k].Type === 'AWS::DynamoDB::Table');
  assert.equal(tableIds.length, 1);
  assert.ok(tableIds[0].startsWith('RelayTable'), `expected RelayTable logical ID, got ${tableIds[0]}`);

  template.hasResource('AWS::DynamoDB::Table', {
    DeletionPolicy: 'Retain',
    UpdateReplacePolicy: 'Retain',
    Properties: {
      BillingMode: 'PAY_PER_REQUEST',
      TimeToLiveSpecification: { AttributeName: 'ttl', Enabled: true },
      PointInTimeRecoverySpecification: { PointInTimeRecoveryEnabled: true },
      KeySchema: [
        { AttributeName: 'pk', KeyType: 'HASH' },
        { AttributeName: 'sk', KeyType: 'RANGE' },
      ],
      GlobalSecondaryIndexes: Match.arrayWith([
        Match.objectLike({ IndexName: 'GSI1', KeySchema: [{ AttributeName: 'gsi1_pk', KeyType: 'HASH' }, { AttributeName: 'gsi1_sk', KeyType: 'RANGE' }] }),
        Match.objectLike({ IndexName: 'GSI2', KeySchema: [{ AttributeName: 'gsi2_pk', KeyType: 'HASH' }, { AttributeName: 'gsi2_sk', KeyType: 'RANGE' }] }),
        Match.objectLike({ IndexName: 'GSI3', KeySchema: [{ AttributeName: 'gsi3_pk', KeyType: 'HASH' }, { AttributeName: 'gsi3_sk', KeyType: 'RANGE' }] }),
      ]),
    },
  });

  const secureBucket = {
    BucketEncryption: { ServerSideEncryptionConfiguration: [{ ServerSideEncryptionByDefault: { SSEAlgorithm: 'AES256' } }] },
    PublicAccessBlockConfiguration: { BlockPublicAcls: true, BlockPublicPolicy: true, IgnorePublicAcls: true, RestrictPublicBuckets: true },
  };
  template.hasResource('AWS::S3::Bucket', {
    DeletionPolicy: 'Retain',
    UpdateReplacePolicy: 'Retain',
    Properties: {
      ...secureBucket,
      LifecycleConfiguration: { Rules: Match.arrayWith([Match.objectLike({ Id: 'ExpireE2EEBlobsAfter1Day', Status: 'Enabled', ExpirationInDays: 1 })]) },
    },
  });
  template.hasResource('AWS::S3::Bucket', {
    DeletionPolicy: 'Retain',
    UpdateReplacePolicy: 'Retain',
    Properties: { ...secureBucket, VersioningConfiguration: { Status: 'Enabled' } },
  });

  template.hasResource('AWS::Logs::LogGroup', {
    DeletionPolicy: 'Retain',
    UpdateReplacePolicy: 'Retain',
    Properties: { LogGroupName: '/aws/lambda/agent-access-relay', RetentionInDays: 30 },
  });
});

test('configures ARM64 RelayFunction, immutable Version, live Alias, APIs, and 2-state TimerMachine', () => {
  const template = synthStack();
  const rev = 'b'.repeat(40);
  const sha = 'c'.repeat(64);

  template.hasResourceProperties('AWS::Lambda::Function', {
    Runtime: 'provided.al2023',
    Architectures: ['arm64'],
    Handler: 'bootstrap',
    MemorySize: 256,
    Timeout: 30,
    Code: { S3Bucket: { Ref: Match.stringLikeRegexp('^RelayArtifactBucket') }, S3Key: `releases/${rev}.zip` },
    Environment: {
      Variables: Match.objectLike({
        RELAY_ENV: 'production',
        RELEASE_REVISION: rev,
        MIN_CLI_VERSION: '0.3.0',
        RELAY_ARTIFACT_KEY: `releases/${rev}.zip`,
        RELAY_ARTIFACT_SHA256: sha,
        RELAY_DYNAMODB_TABLE: { Ref: Match.stringLikeRegexp('^RelayTable') },
        RELAY_BLOB_BUCKET: { Ref: Match.stringLikeRegexp('^RelayBlobBucket') },
        SSM_PARAM_PREFIX: '/agent-access/prod',
        APPLE_BUNDLE_ID: 'com.conncastle.agentaccess',
        APPLE_PRODUCT_ID: 'com.conncastle.agentaccess.pro.yearly',
      }),
    },
    VpcConfig: Match.absent(),
  });

  template.hasResource('AWS::Lambda::Version', {
    DeletionPolicy: 'Retain',
    UpdateReplacePolicy: 'Retain',
    Properties: {
      CodeSha256: Buffer.from(sha, 'hex').toString('base64'),
      Description: `cdk rev:${rev} min:0.3.0 sha256:${sha}`,
    },
  });
  template.hasResourceProperties('AWS::Lambda::Alias', {
    Name: 'live',
    FunctionName: { Ref: Match.stringLikeRegexp('^RelayFunction') },
  });

  // Floor-only change with same artifact mutates Version description to force PublishVersion.
  const floorOnly = synthStack({ minimum: '0.4.0' });
  floorOnly.hasResourceProperties('AWS::Lambda::Version', {
    Description: `cdk rev:${rev} min:0.4.0 sha256:${sha}`,
  });

  template.hasResourceProperties('AWS::ApiGatewayV2::Api', { Name: 'agent-access-http', ProtocolType: 'HTTP' });
  template.hasResourceProperties('AWS::ApiGatewayV2::Api', { Name: 'agent-access-ws', ProtocolType: 'WEBSOCKET' });
  template.hasResourceProperties('AWS::ApiGatewayV2::DomainName', { DomainName: 'api.agent-access.dev' });
  template.hasResourceProperties('AWS::ApiGatewayV2::DomainName', { DomainName: 'ws.agent-access.dev' });
  template.hasResourceProperties('AWS::ApiGatewayV2::Stage', {
    StageName: 'prod',
    AutoDeploy: true,
    DefaultRouteSettings: { DataTraceEnabled: false, LoggingLevel: 'OFF' },
  });
  for (const RouteKey of ['$connect', '$default', '$disconnect']) {
    template.hasResourceProperties('AWS::ApiGatewayV2::Route', { RouteKey });
  }
  template.hasResourceProperties('AWS::StepFunctions::StateMachine', {
    StateMachineName: 'agent-access-relay-timer',
    StateMachineType: 'STANDARD',
  });
});

test('configures only DynamoDB and serverless CloudWatch alarms routed to AlertTopic', () => {
  const template = synthStack();
  const alertTopicAction = [{ Ref: Match.stringLikeRegexp('^AlertTopic') }];

  template.hasResourceProperties('AWS::SNS::Topic', { DisplayName: 'Agent Access Relay Alerts' });
  template.resourceCountIs('AWS::CloudWatch::Alarm', 7);
  template.resourceCountIs('AWS::Logs::MetricFilter', 2);

  for (const [event, metricName] of [
    ['apns_error', 'ApnsErrorCount'],
    ['apple_verify_error', 'AppleVerifyErrorCount'],
  ]) {
    template.hasResourceProperties('AWS::Logs::MetricFilter', {
      FilterPattern: `{ $.event = "${event}" }`,
      MetricTransformations: [Match.objectLike({ MetricNamespace: 'AgentAccess/ServerlessRelay', MetricName: metricName, MetricValue: '1' })],
    });
  }

  for (const [Namespace, MetricName, Threshold] of [
    ['AWS/DynamoDB', 'ReadThrottleEvents', 1],
    ['AWS/DynamoDB', 'WriteThrottleEvents', 1],
    ['AWS/Lambda', 'Errors', 3],
    ['AWS/Lambda', 'Throttles', 1],
    ['AWS/States', 'ExecutionsFailed', 1],
    ['AgentAccess/ServerlessRelay', 'ApnsErrorCount', 3],
    ['AgentAccess/ServerlessRelay', 'AppleVerifyErrorCount', 3],
  ] as const) {
    template.hasResourceProperties('AWS::CloudWatch::Alarm', {
      Namespace,
      MetricName,
      Threshold,
      ComparisonOperator: 'GreaterThanOrEqualToThreshold',
      AlarmActions: alertTopicAction,
    });
  }
});

test('RelayFunction IAM policy grants least-privilege ManageConnections, SFN StartExecution, and all 8 SSM paths', () => {
  const template = synthStack();
  const sfnArn = {
    'Fn::Join': ['', ['arn:', { Ref: 'AWS::Partition' }, ':states:us-east-1:000000000000:stateMachine:agent-access-relay-timer']],
  };
  const ssmArn = (name: string) => ({
    'Fn::Join': ['', ['arn:', { Ref: 'AWS::Partition' }, `:ssm:us-east-1:000000000000:parameter/${name}`]],
  });
  const expectedSsmPaths = [
    'agent-access/prod/apns-key-p8',
    'agent-access/prod/apns-key-id',
    'agent-access/prod/apple-team-id',
    'agent-access/prod/appstore-key-p8',
    'agent-access/prod/appstore-key-id',
    'agent-access/prod/appstore-issuer-id',
    'agent-access/prod/siwa-key-p8',
    'agent-access/prod/siwa-key-id',
  ];
  template.hasResourceProperties('AWS::IAM::Policy', {
    PolicyDocument: {
      Statement: Match.arrayWith([
        Match.objectLike({ Action: 'execute-api:ManageConnections', Effect: 'Allow' }),
        Match.objectLike({ Action: 'states:StartExecution', Effect: 'Allow', Resource: sfnArn }),
        Match.objectLike({
          Action: ['ssm:GetParameters', 'ssm:GetParameter'],
          Effect: 'Allow',
          Resource: expectedSsmPaths.map(ssmArn),
        }),
      ]),
    },
  });
});

test('bootstrapBucketsOnly stages stateful storage and alerts before RelayFunction creation', () => {
  const template = synthStack({
    bootstrapBucketsOnly: true,
    artifactKey: undefined,
    artifactSha256: undefined,
    releaseRevision: undefined,
    minimum: undefined,
  });

  template.resourceCountIs('AWS::DynamoDB::Table', 1);
  template.resourceCountIs('AWS::S3::Bucket', 2);
  template.resourceCountIs('AWS::SNS::Topic', 1);
  template.resourceCountIs('AWS::CloudWatch::Alarm', 2);
  template.resourceCountIs('AWS::Lambda::Function', 0);
  template.resourceCountIs('AWS::ApiGatewayV2::Api', 0);
  template.resourceCountIs('AWS::StepFunctions::StateMachine', 0);
  template.hasOutput('DynamoTableName', {});
  template.hasOutput('AlertTopicArn', {});
  template.hasOutput('RelayArtifactBucketName', {});
  template.hasOutput('RelayBlobBucketName', {});
});
