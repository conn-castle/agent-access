import * as assert from 'node:assert/strict';
import { test } from 'node:test';
import * as cdk from 'aws-cdk-lib';
import { Match, Template } from 'aws-cdk-lib/assertions';
import { AgentAccessStack } from '../lib/agent-access-stack.js';

function synthStack(): Template {
  const app = new cdk.App();
  const stack = new AgentAccessStack(app, 'TestAgentAccessStack', {
    env: { account: '000000000000', region: 'us-east-1' },
    imageDigest: 'sha256:' + 'a'.repeat(64),
    releaseRevision: 'b'.repeat(40),
    minimum: '0.3.0',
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
          { Name: 'RELEASE_REVISION', Value: 'b'.repeat(40) },
          { Name: 'MIN_CLI_VERSION', Value: '0.3.0' },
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

  template.resourceCountIs('AWS::CloudWatch::Alarm', 7);
});
