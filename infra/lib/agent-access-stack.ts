import * as fs from 'node:fs';
import * as path from 'node:path';
import * as cdk from 'aws-cdk-lib';
import * as acm from 'aws-cdk-lib/aws-certificatemanager';
import * as cloudwatch from 'aws-cdk-lib/aws-cloudwatch';
import * as cwActions from 'aws-cdk-lib/aws-cloudwatch-actions';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import * as ec2 from 'aws-cdk-lib/aws-ec2';
import * as ecrAssets from 'aws-cdk-lib/aws-ecr-assets';
import * as ecs from 'aws-cdk-lib/aws-ecs';
import * as elbv2 from 'aws-cdk-lib/aws-elasticloadbalancingv2';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as sns from 'aws-cdk-lib/aws-sns';
import * as ssm from 'aws-cdk-lib/aws-ssm';
import { Construct } from 'constructs';

export interface AgentAccessStackProps extends cdk.StackProps {
  /**
   * Optional ACM certificate ARN override (primarily for tests).
   * When omitted, reads ACM_CERTIFICATE_ARN from env or creates a CfnParameter.
   */
  readonly certificateArn?: string;
  /**
   * Optional container image override (primarily for tests).
   * When omitted, builds from ../relay/Dockerfile.
   */
  readonly relayImage?: ecs.ContainerImage;
}

export class AgentAccessStack extends cdk.Stack {
  public readonly table: dynamodb.Table;
  public readonly cluster: ecs.Cluster;
  public readonly service: ecs.FargateService;
  public readonly loadBalancer: elbv2.ApplicationLoadBalancer;
  public readonly logGroup: logs.LogGroup;
  public readonly alertTopic: sns.Topic;

  public override get availabilityZones(): string[] {
    if (cdk.Token.isUnresolved(this.region)) {
      return super.availabilityZones;
    }
    return [`${this.region}a`, `${this.region}b`];
  }

  constructor(scope: Construct, id: string, props?: AgentAccessStackProps) {
    super(scope, id, props);

    const vpc = new ec2.Vpc(this, 'Vpc', {
      maxAzs: 2,
      natGateways: 0,
      subnetConfiguration: [
        {
          name: 'Public',
          subnetType: ec2.SubnetType.PUBLIC,
          cidrMask: 24,
        },
      ],
    });

    const table = new dynamodb.Table(this, 'RelayTable', {
      partitionKey: { name: 'pk', type: dynamodb.AttributeType.STRING },
      sortKey: { name: 'sk', type: dynamodb.AttributeType.STRING },
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      pointInTimeRecoverySpecification: {
        pointInTimeRecoveryEnabled: true,
      },
      timeToLiveAttribute: 'ttl',
      removalPolicy: cdk.RemovalPolicy.RETAIN,
    });

    // Generic sparse GSIs in single-table DynamoDB layout:
    // - GSI1: non-terminal requests (scheduler scan) and user-owned tokens / orig_tx mappings
    // - GSI2: device lookup by device_id and per-user active requests
    // - GSI3: sparse per-user request lookups (all requests for account deletion cleanup)
    table.addGlobalSecondaryIndex({
      indexName: 'GSI1',
      partitionKey: { name: 'gsi1_pk', type: dynamodb.AttributeType.STRING },
      sortKey: { name: 'gsi1_sk', type: dynamodb.AttributeType.STRING },
      projectionType: dynamodb.ProjectionType.ALL,
    });
    table.addGlobalSecondaryIndex({
      indexName: 'GSI2',
      partitionKey: { name: 'gsi2_pk', type: dynamodb.AttributeType.STRING },
      sortKey: { name: 'gsi2_sk', type: dynamodb.AttributeType.STRING },
      projectionType: dynamodb.ProjectionType.ALL,
    });
    table.addGlobalSecondaryIndex({
      indexName: 'GSI3',
      partitionKey: { name: 'gsi3_pk', type: dynamodb.AttributeType.STRING },
      sortKey: { name: 'gsi3_sk', type: dynamodb.AttributeType.STRING },
      projectionType: dynamodb.ProjectionType.ALL,
    });
    this.table = table;

    const logGroup = new logs.LogGroup(this, 'RelayLogGroup', {
      logGroupName: '/ecs/agent-access-relay',
      retention: logs.RetentionDays.ONE_MONTH,
      removalPolicy: cdk.RemovalPolicy.RETAIN,
    });
    this.logGroup = logGroup;

    const cluster = new ecs.Cluster(this, 'RelayCluster', {
      vpc,
      containerInsightsV2: ecs.ContainerInsights.ENHANCED,
    });
    this.cluster = cluster;

    const taskDefinition = new ecs.FargateTaskDefinition(this, 'RelayTaskDef', {
      cpu: 256,
      memoryLimitMiB: 512,
      runtimePlatform: {
        cpuArchitecture: ecs.CpuArchitecture.ARM64,
        operatingSystemFamily: ecs.OperatingSystemFamily.LINUX,
      },
    });
    table.grantReadWriteData(taskDefinition.taskRole);

    let containerImage: ecs.ContainerImage;
    if (props?.relayImage) {
      containerImage = props.relayImage;
    } else {
      const repoRoot = path.resolve(__dirname, '..', '..');
      const dockerfilePath = path.join(repoRoot, 'relay', 'Dockerfile');
      if (!fs.existsSync(dockerfilePath)) {
        throw new Error(
          `relay/Dockerfile not found at ${dockerfilePath}; pass props.relayImage or provide relay/Dockerfile.`,
        );
      }
      containerImage = ecs.ContainerImage.fromAsset(repoRoot, {
        file: 'relay/Dockerfile',
        platform: ecrAssets.Platform.LINUX_ARM64,
        exclude: [
          '.*',
          '.*/**',
          'apple',
          'apple/**',
          'bin',
          'bin/**',
          'cli',
          'cli/**',
          'dist',
          'dist/**',
          'delivery',
          'delivery/**',
          'docs',
          'docs/**',
          'e2e',
          'e2e/**',
          'infra',
          'infra/**',
          'web',
          'web/**',
        ],
      });
    }

    const ssmSecretMappings: Array<{ envName: string; id: string; parameterName: string }> = [
      { envName: 'APNS_PRIVATE_KEY_P8', id: 'ApnsKeyP8Param', parameterName: '/agent-access/prod/apns-key-p8' },
      { envName: 'APNS_KEY_ID', id: 'ApnsKeyIdParam', parameterName: '/agent-access/prod/apns-key-id' },
      { envName: 'APPLE_TEAM_ID', id: 'AppleTeamIdParam', parameterName: '/agent-access/prod/apple-team-id' },
      { envName: 'APPSTORE_PRIVATE_KEY_P8', id: 'AppStoreKeyP8Param', parameterName: '/agent-access/prod/appstore-key-p8' },
      { envName: 'APPSTORE_KEY_ID', id: 'AppStoreKeyIdParam', parameterName: '/agent-access/prod/appstore-key-id' },
      { envName: 'APPSTORE_ISSUER_ID', id: 'AppStoreIssuerIdParam', parameterName: '/agent-access/prod/appstore-issuer-id' },
      { envName: 'SIWA_PRIVATE_KEY_P8', id: 'SiwaKeyP8Param', parameterName: '/agent-access/prod/siwa-key-p8' },
      { envName: 'SIWA_KEY_ID', id: 'SiwaKeyIdParam', parameterName: '/agent-access/prod/siwa-key-id' },
    ];

    const secrets: Record<string, ecs.Secret> = {};
    for (const item of ssmSecretMappings) {
      const param = ssm.StringParameter.fromSecureStringParameterAttributes(this, item.id, {
        parameterName: item.parameterName,
      });
      secrets[item.envName] = ecs.Secret.fromSsmParameter(param);
    }

    taskDefinition.addContainer('RelayContainer', {
      image: containerImage,
      portMappings: [{ containerPort: 8080, protocol: ecs.Protocol.TCP }],
      environment: {
        RELAY_ENV: 'production',
        RELEASE_REVISION: process.env.GITHUB_SHA ?? 'local',
        MIN_CLI_VERSION: process.env.MIN_CLI_VERSION ?? '',
        RELAY_DYNAMODB_TABLE: table.tableName,
        PORT: '8080',
        APPLE_BUNDLE_ID: 'com.conncastle.agentaccess',
        APPLE_PRODUCT_ID: 'com.conncastle.agentaccess.pro.yearly',
      },
      secrets,
      logging: ecs.LogDrivers.awsLogs({
        logGroup,
        streamPrefix: 'relay',
      }),
    });

    const albSecurityGroup = new ec2.SecurityGroup(this, 'AlbSecurityGroup', {
      vpc,
      description: 'Allow inbound HTTPS and HTTP redirect traffic to the relay ALB',
      allowAllOutbound: true,
    });
    albSecurityGroup.addIngressRule(ec2.Peer.anyIpv4(), ec2.Port.tcp(443), 'HTTPS from internet');
    albSecurityGroup.addIngressRule(ec2.Peer.anyIpv4(), ec2.Port.tcp(80), 'HTTP redirect from internet');

    const serviceSecurityGroup = new ec2.SecurityGroup(this, 'RelayServiceSecurityGroup', {
      vpc,
      description: 'Allow relay container traffic only from the ALB',
      allowAllOutbound: true,
    });
    serviceSecurityGroup.addIngressRule(albSecurityGroup, ec2.Port.tcp(8080), 'HTTP and WebSocket from ALB');

    // Single-task deployment (0%/100%) prevents split WebSocket presence across tasks during deploys.
    const service = new ecs.FargateService(this, 'RelayService', {
      cluster,
      taskDefinition,
      desiredCount: 1,
      minHealthyPercent: 0,
      maxHealthyPercent: 100,
      circuitBreaker: { enable: true, rollback: true },
      assignPublicIp: true,
      vpcSubnets: { subnetType: ec2.SubnetType.PUBLIC },
      securityGroups: [serviceSecurityGroup],
      healthCheckGracePeriod: cdk.Duration.seconds(30),
    });
    this.service = service;

    const certificateArn =
      props?.certificateArn ??
      (process.env.ACM_CERTIFICATE_ARN && process.env.ACM_CERTIFICATE_ARN.trim() !== ''
        ? process.env.ACM_CERTIFICATE_ARN.trim()
        : new cdk.CfnParameter(this, 'AcmCertificateArn', {
            type: 'String',
            description: 'ACM certificate ARN for the HTTPS ALB listener.',
          }).valueAsString);

    const certificate = acm.Certificate.fromCertificateArn(this, 'AlbCertificate', certificateArn);

    const alb = new elbv2.ApplicationLoadBalancer(this, 'RelayAlb', {
      vpc,
      internetFacing: true,
      securityGroup: albSecurityGroup,
      idleTimeout: cdk.Duration.seconds(300),
    });
    this.loadBalancer = alb;

    const httpsListener = alb.addListener('HttpsListener', {
      port: 443,
      protocol: elbv2.ApplicationProtocol.HTTPS,
      certificates: [certificate],
      open: false,
    });

    httpsListener.addTargets('RelayTargets', {
      port: 8080,
      protocol: elbv2.ApplicationProtocol.HTTP,
      targets: [service],
      deregistrationDelay: cdk.Duration.seconds(10),
      healthCheck: {
        path: '/healthz',
        protocol: elbv2.Protocol.HTTP,
        port: '8080',
        interval: cdk.Duration.seconds(30),
        timeout: cdk.Duration.seconds(5),
        healthyThresholdCount: 2,
        unhealthyThresholdCount: 3,
        healthyHttpCodes: '200',
      },
    });

    alb.addRedirect({
      sourcePort: 80,
      sourceProtocol: elbv2.ApplicationProtocol.HTTP,
      targetPort: 443,
      targetProtocol: elbv2.ApplicationProtocol.HTTPS,
      open: false,
    });

    const alertTopic = new sns.Topic(this, 'AlertTopic', {
      displayName: 'Agent Access Relay Alerts',
    });
    this.alertTopic = alertTopic;
    const snsAlarmAction = new cwActions.SnsAction(alertTopic);

    // CloudWatch Alarms
    const ecsRunningTasksLowAlarm = new cloudwatch.Alarm(this, 'EcsRunningTasksLowAlarm', {
      alarmDescription: 'Alerts when ECS running task count drops below 1.',
      metric: new cloudwatch.Metric({
        namespace: 'ECS/ContainerInsights',
        metricName: 'RunningTaskCount',
        dimensionsMap: {
          ClusterName: cluster.clusterName,
          ServiceName: service.serviceName,
        },
        period: cdk.Duration.minutes(1),
        statistic: 'Minimum',
      }),
      threshold: 1,
      comparisonOperator: cloudwatch.ComparisonOperator.LESS_THAN_THRESHOLD,
      evaluationPeriods: 2,
      treatMissingData: cloudwatch.TreatMissingData.BREACHING,
    });
    ecsRunningTasksLowAlarm.addAlarmAction(snsAlarmAction);

    const albElb5xxAlarm = new cloudwatch.Alarm(this, 'AlbElb5xxAlarm', {
      alarmDescription: 'Alerts when ALB emits >= 5 ELB 5XX responses in 5 minutes.',
      metric: alb.metrics.httpCodeElb(elbv2.HttpCodeElb.ELB_5XX_COUNT, {
        period: cdk.Duration.minutes(5),
        statistic: 'Sum',
      }),
      threshold: 5,
      comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      evaluationPeriods: 1,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    });
    albElb5xxAlarm.addAlarmAction(snsAlarmAction);

    const albTarget5xxAlarm = new cloudwatch.Alarm(this, 'AlbTarget5xxAlarm', {
      alarmDescription: 'Alerts when relay targets emit >= 5 HTTP 5XX responses in 5 minutes.',
      metric: alb.metrics.httpCodeTarget(elbv2.HttpCodeTarget.TARGET_5XX_COUNT, {
        period: cdk.Duration.minutes(5),
        statistic: 'Sum',
      }),
      threshold: 5,
      comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      evaluationPeriods: 1,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    });
    albTarget5xxAlarm.addAlarmAction(snsAlarmAction);

    const dynamoReadThrottleAlarm = new cloudwatch.Alarm(this, 'DynamoReadThrottleAlarm', {
      alarmDescription: 'Alerts on DynamoDB read throttle events.',
      metric: table.metric('ReadThrottleEvents', {
        period: cdk.Duration.minutes(5),
        statistic: 'Sum',
      }),
      threshold: 1,
      comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      evaluationPeriods: 1,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    });
    dynamoReadThrottleAlarm.addAlarmAction(snsAlarmAction);

    const dynamoWriteThrottleAlarm = new cloudwatch.Alarm(this, 'DynamoWriteThrottleAlarm', {
      alarmDescription: 'Alerts on DynamoDB write throttle events.',
      metric: table.metric('WriteThrottleEvents', {
        period: cdk.Duration.minutes(5),
        statistic: 'Sum',
      }),
      threshold: 1,
      comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      evaluationPeriods: 1,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    });
    dynamoWriteThrottleAlarm.addAlarmAction(snsAlarmAction);

    const apnsErrorFilter = new logs.MetricFilter(this, 'ApnsErrorMetricFilter', {
      logGroup,
      metricNamespace: 'AgentAccess/Relay',
      metricName: 'ApnsErrorCount',
      filterPattern: logs.FilterPattern.stringValue('$.event', '=', 'apns_error'),
      metricValue: '1',
    });

    const apnsErrorAlarm = new cloudwatch.Alarm(this, 'ApnsErrorAlarm', {
      alarmDescription: 'Alerts when >= 3 apns_error structured log events occur in 5 minutes.',
      metric: apnsErrorFilter.metric({
        period: cdk.Duration.minutes(5),
        statistic: 'Sum',
      }),
      threshold: 3,
      comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      evaluationPeriods: 1,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    });
    apnsErrorAlarm.addAlarmAction(snsAlarmAction);

    const appleVerifyErrorFilter = new logs.MetricFilter(this, 'AppleVerifyErrorMetricFilter', {
      logGroup,
      metricNamespace: 'AgentAccess/Relay',
      metricName: 'AppleVerifyErrorCount',
      filterPattern: logs.FilterPattern.stringValue('$.event', '=', 'apple_verify_error'),
      metricValue: '1',
    });

    const appleVerifyErrorAlarm = new cloudwatch.Alarm(this, 'AppleVerifyErrorAlarm', {
      alarmDescription: 'Alerts when >= 3 apple_verify_error structured log events occur in 5 minutes.',
      metric: appleVerifyErrorFilter.metric({
        period: cdk.Duration.minutes(5),
        statistic: 'Sum',
      }),
      threshold: 3,
      comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      evaluationPeriods: 1,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    });
    appleVerifyErrorAlarm.addAlarmAction(snsAlarmAction);

    new cdk.CfnOutput(this, 'LoadBalancerDnsName', {
      value: alb.loadBalancerDnsName,
    });
    new cdk.CfnOutput(this, 'DynamoTableName', {
      value: table.tableName,
    });
    new cdk.CfnOutput(this, 'EcsClusterName', {
      value: cluster.clusterName,
    });
    new cdk.CfnOutput(this, 'EcsServiceName', {
      value: service.serviceName,
    });
    new cdk.CfnOutput(this, 'LogGroupName', {
      value: logGroup.logGroupName,
    });
    new cdk.CfnOutput(this, 'AlertTopicArn', {
      value: alertTopic.topicArn,
    });
  }
}
