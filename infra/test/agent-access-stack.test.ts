import * as assert from 'node:assert/strict';
import { test } from 'node:test';
import * as cdk from 'aws-cdk-lib';
import { Match, Template } from 'aws-cdk-lib/assertions';
import { AgentAccessStack, type AgentAccessStackProps } from '../lib/agent-access-stack.js';

function synthStack(props: AgentAccessStackProps): Template {
  const stack = new AgentAccessStack(new cdk.App(), 'TestAgentAccessStack', {
    env: { account: '000000000000', region: 'us-east-1' },
    ...props,
  });
  return Template.fromStack(stack);
}

const rev = 'b'.repeat(40);
const sha = 'c'.repeat(64);
const pins = { artifactKey: `releases/${rev}.zip`, artifactSha256: sha, releaseRevision: rev, minimum: '0.3.0' };
const template = synthStack(pins);

test('only serverless resources, certificate parameter and outputs remain', () => {
  const json = template.toJSON();
  for (const { Type } of Object.values<{ Type: string }>(json.Resources)) {
    assert.doesNotMatch(Type, /^AWS::(ECS|EC2|ElasticLoadBalancingV2)::/);
  }
  template.resourceCountIs('AWS::Lambda::Function', 1);
  template.resourceCountIs('AWS::Logs::LogGroup', 1);
  assert.equal(json.Parameters?.AcmCertificateArn, undefined);
  template.hasParameter('ServerlessAcmCertificateArn', { Type: 'String' });
  assert.deepEqual(Object.keys(json.Outputs).sort(), [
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
  ]);
  assert.doesNotMatch(JSON.stringify(json), /--dev-auth|\/ecs\/agent-access-relay/);
});

const retained = { DeletionPolicy: 'Retain', UpdateReplacePolicy: 'Retain' };

test('preserves RelayTable, encrypted S3 buckets, and serverless log group with Retain policies', () => {
  assert.equal(template.getResourceId('AWS::DynamoDB::Table'), 'RelayTable2227AAF8');
  template.hasResource('AWS::DynamoDB::Table', {
    ...retained,
    Properties: {
      BillingMode: 'PAY_PER_REQUEST',
      TimeToLiveSpecification: { AttributeName: 'ttl', Enabled: true },
      PointInTimeRecoverySpecification: { PointInTimeRecoveryEnabled: true },
      KeySchema: [
        { AttributeName: 'pk', KeyType: 'HASH' },
        { AttributeName: 'sk', KeyType: 'RANGE' },
      ],
      GlobalSecondaryIndexes: Match.arrayWith([1, 2, 3].map((i) => Match.objectLike({
        IndexName: `GSI${i}`,
        KeySchema: [
          { AttributeName: `gsi${i}_pk`, KeyType: 'HASH' },
          { AttributeName: `gsi${i}_sk`, KeyType: 'RANGE' },
        ],
      }))),
    },
  });

  const secureBucket = {
    BucketEncryption: { ServerSideEncryptionConfiguration: [{ ServerSideEncryptionByDefault: { SSEAlgorithm: 'AES256' } }] },
    PublicAccessBlockConfiguration: { BlockPublicAcls: true, BlockPublicPolicy: true, IgnorePublicAcls: true, RestrictPublicBuckets: true },
  };
  template.hasResource('AWS::S3::Bucket', {
    ...retained,
    Properties: {
      ...secureBucket,
      LifecycleConfiguration: {
        Rules: Match.arrayWith([
          Match.objectLike({ Id: 'ExpireE2EEBlobsAfter1Day', Status: 'Enabled', ExpirationInDays: 1 }),
        ]),
      },
    },
  });
  template.hasResource('AWS::S3::Bucket', {
    ...retained,
    Properties: { ...secureBucket, VersioningConfiguration: { Status: 'Enabled' } },
  });

  template.hasResource('AWS::Logs::LogGroup', {
    ...retained,
    Properties: { LogGroupName: '/aws/lambda/agent-access-relay', RetentionInDays: 30 },
  });
});

test('configures ARM64 RelayFunction, immutable Version, live Alias, APIs, and 2-state TimerMachine', () => {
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
    ...retained,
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
  const floorOnly = synthStack({ ...pins, minimum: '0.4.0' });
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
      AlarmActions: [{ Ref: Match.stringLikeRegexp('^AlertTopic') }],
    });
  }
});

test('RelayFunction IAM policy grants least-privilege ManageConnections, SFN StartExecution, and all 8 SSM paths', () => {
  const sfnArn = {
    'Fn::Join': ['', ['arn:', { Ref: 'AWS::Partition' }, ':states:us-east-1:000000000000:stateMachine:agent-access-relay-timer']],
  };
  const ssmArn = (name: string) => ({
    'Fn::Join': ['', ['arn:', { Ref: 'AWS::Partition' }, `:ssm:us-east-1:000000000000:parameter/agent-access/prod/${name}`]],
  });
  template.hasResourceProperties('AWS::IAM::Policy', {
    PolicyDocument: {
      Statement: Match.arrayWith([
        Match.objectLike({ Action: 'execute-api:ManageConnections', Effect: 'Allow' }),
        Match.objectLike({ Action: 'states:StartExecution', Effect: 'Allow', Resource: sfnArn }),
        Match.objectLike({
          Action: ['ssm:GetParameters', 'ssm:GetParameter'],
          Effect: 'Allow',
          Resource: [
            ssmArn('apns-key-p8'), ssmArn('apns-key-id'), ssmArn('apple-team-id'),
            ssmArn('appstore-key-p8'), ssmArn('appstore-key-id'), ssmArn('appstore-issuer-id'),
            ssmArn('siwa-key-p8'), ssmArn('siwa-key-id'),
          ],
        }),
      ]),
    },
  });
});

test('bootstrapBucketsOnly stages stateful storage and alerts before RelayFunction creation', () => {
  const template = synthStack({ bootstrapBucketsOnly: true });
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
