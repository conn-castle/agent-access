import * as cdk from 'aws-cdk-lib';
import * as acm from 'aws-cdk-lib/aws-certificatemanager';
import * as apigwv2 from 'aws-cdk-lib/aws-apigatewayv2';
import * as apigwv2Integrations from 'aws-cdk-lib/aws-apigatewayv2-integrations';
import * as cloudwatch from 'aws-cdk-lib/aws-cloudwatch';
import * as cwActions from 'aws-cdk-lib/aws-cloudwatch-actions';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import * as ec2 from 'aws-cdk-lib/aws-ec2';
import * as ecr from 'aws-cdk-lib/aws-ecr';
import * as ecs from 'aws-cdk-lib/aws-ecs';
import * as elbv2 from 'aws-cdk-lib/aws-elasticloadbalancingv2';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as s3 from 'aws-cdk-lib/aws-s3';
import * as sns from 'aws-cdk-lib/aws-sns';
import * as ssm from 'aws-cdk-lib/aws-ssm';
import * as sfn from 'aws-cdk-lib/aws-stepfunctions';
import * as sfnTasks from 'aws-cdk-lib/aws-stepfunctions-tasks';
import { Construct } from 'constructs';

export interface AgentAccessStackProps extends cdk.StackProps {
  /**
   * Optional ACM certificate ARN override for the existing ALB (primarily for tests).
   * When omitted, reads ACM_CERTIFICATE_ARN from env or creates a CfnParameter.
   */
  readonly certificateArn?: string;
  /**
   * Optional ACM certificate ARN override covering api.agent-access.dev and
   * ws.agent-access.dev (primarily for tests).
   * When omitted, reads SERVERLESS_ACM_CERTIFICATE_ARN from env or creates a CfnParameter.
   */
  readonly serverlessCertificateArn?: string;
  /** Legacy ECS pins preserved untouched during Phase 1 App Review overlap. */
  readonly imageDigest: string;
  readonly ecsReleaseRevision: string;
  readonly ecsMinimum: string;
  /**
   * One-time first-deploy staging mode: creates RelayArtifactBucket and
   * RelayBlobBucket (leaving RelayTable and ECS untouched) so the operator can
   * upload the pinned Lambda zip before creating RelayFunction.
   */
  readonly bootstrapBucketsOnly?: boolean;
  /** Serverless Lambda pins (required unless bootstrapBucketsOnly is true). */
  readonly artifactKey?: string;
  readonly artifactSha256?: string;
  readonly releaseRevision?: string;
  readonly minimum?: string;
}

export class AgentAccessStack extends cdk.Stack {
  public readonly table: dynamodb.Table;
  public readonly cluster: ecs.Cluster;
  public readonly service: ecs.FargateService;
  public readonly loadBalancer: elbv2.ApplicationLoadBalancer;
  public readonly logGroup: logs.LogGroup;
  public readonly alertTopic: sns.Topic;
  public readonly blobBucket: s3.Bucket;
  public readonly artifactBucket: s3.Bucket;
  public readonly relayFunction?: lambda.Function;
  public readonly relayLiveAlias?: lambda.Alias;
  public readonly httpApi?: apigwv2.HttpApi;
  public readonly webSocketApi?: apigwv2.WebSocketApi;
  public readonly timerMachine?: sfn.StateMachine;
  public readonly serverlessLogGroup?: logs.LogGroup;

  public override get availabilityZones(): string[] {
    if (cdk.Token.isUnresolved(this.region)) {
      return super.availabilityZones;
    }
    return [`${this.region}a`, `${this.region}b`];
  }

  constructor(scope: Construct, id: string, props: AgentAccessStackProps) {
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
    // Leave the previous revision active for rollback after a stack update.
    taskDefinition.applyRemovalPolicy(cdk.RemovalPolicy.RETAIN);
    table.grantReadWriteData(taskDefinition.taskRole);

    // Infrastructure deployments must preserve the release selected by Delivery.
    const repository = ecr.Repository.fromRepositoryName(this, 'RelayImages', 'agent-access-relay');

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
      image: ecs.ContainerImage.fromEcrRepository(repository, props.imageDigest),
      portMappings: [{ containerPort: 8080, protocol: ecs.Protocol.TCP }],
      environment: {
        RELAY_ENV: 'production',
        RELEASE_REVISION: props.ecsReleaseRevision,
        MIN_CLI_VERSION: props.ecsMinimum,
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
      props.certificateArn ??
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

    // =========================================================================
    // Phase 1 Additive Serverless Relay (api.agent-access.dev + ws.agent-access.dev)
    // Shares RelayTable (with isolated SACTREQ# active pointers) and AlertTopic
    // while keeping existing ECS/ALB/VPC (relay.agent-access.dev) intact during
    // App Review overlap.
    // =========================================================================

    const blobBucket = new s3.Bucket(this, 'RelayBlobBucket', {
      encryption: s3.BucketEncryption.S3_MANAGED,
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      enforceSSL: true,
      lifecycleRules: [
        {
          id: 'ExpireE2EEBlobsAfter1Day',
          enabled: true,
          expiration: cdk.Duration.days(1),
          abortIncompleteMultipartUploadAfter: cdk.Duration.days(1),
        },
      ],
      removalPolicy: cdk.RemovalPolicy.RETAIN,
    });
    this.blobBucket = blobBucket;

    const artifactBucket = new s3.Bucket(this, 'RelayArtifactBucket', {
      versioned: true,
      encryption: s3.BucketEncryption.S3_MANAGED,
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      enforceSSL: true,
      removalPolicy: cdk.RemovalPolicy.RETAIN,
    });
    this.artifactBucket = artifactBucket;

    new cdk.CfnOutput(this, 'RelayArtifactBucketName', {
      value: artifactBucket.bucketName,
    });
    new cdk.CfnOutput(this, 'RelayBlobBucketName', {
      value: blobBucket.bucketName,
    });

    if (props.bootstrapBucketsOnly) {
      return;
    }

    const artifactKey = props.artifactKey?.trim();
    const artifactSha256 = props.artifactSha256?.trim();
    const releaseRevision = props.releaseRevision?.trim();
    const minimum = props.minimum;
    if (!artifactKey || !artifactSha256 || !/^[a-f0-9]{64}$/.test(artifactSha256) || !releaseRevision || minimum === undefined) {
      throw new Error('artifactKey, artifactSha256 (64 lower-hex), releaseRevision, and minimum are required unless bootstrapBucketsOnly is true');
    }

    const serverlessCertificateArn =
      props.serverlessCertificateArn ??
      (process.env.SERVERLESS_ACM_CERTIFICATE_ARN && process.env.SERVERLESS_ACM_CERTIFICATE_ARN.trim() !== ''
        ? process.env.SERVERLESS_ACM_CERTIFICATE_ARN.trim()
        : new cdk.CfnParameter(this, 'ServerlessAcmCertificateArn', {
            type: 'String',
            description: 'ACM certificate ARN covering api.agent-access.dev and ws.agent-access.dev.',
          }).valueAsString);

    const serverlessCertificate = acm.Certificate.fromCertificateArn(
      this,
      'ServerlessCertificate',
      serverlessCertificateArn,
    );

    const serverlessLogGroup = new logs.LogGroup(this, 'ServerlessRelayLogGroup', {
      logGroupName: '/aws/lambda/agent-access-relay',
      retention: logs.RetentionDays.ONE_MONTH,
      removalPolicy: cdk.RemovalPolicy.RETAIN,
    });
    this.serverlessLogGroup = serverlessLogGroup;

    // Create WebSocketApi before RelayFunction so RELAY_WS_ENDPOINT can reference apiId without cycles.
    const webSocketApi = new apigwv2.WebSocketApi(this, 'ServerlessWebSocketApi', {
      apiName: 'agent-access-ws',
    });
    this.webSocketApi = webSocketApi;

    // Deterministic Step Functions ARN breaks the RelayFunction -> LiveAlias -> TimerMachine -> RelayFunction cycle.
    const timerStateMachineName = 'agent-access-relay-timer';
    const timerStateMachineArn = this.formatArn({
      service: 'states',
      resource: 'stateMachine',
      resourceName: timerStateMachineName,
      arnFormat: cdk.ArnFormat.COLON_RESOURCE_NAME,
    });

    const wsStageName = 'prod';
    const artifactCodeSha256Base64 = Buffer.from(artifactSha256, 'hex').toString('base64');
    // Distinct CDK prefix + full pinned metadata (rev, min, sha256) guarantees
    // CloudFormation mutates $LATEST configuration before PublishVersion even
    // after an out-of-band Delivery release or floor-only activation.
    const versionDescription = `cdk rev:${releaseRevision} min:${minimum} sha256:${artifactSha256}`;

    const relayFunction = new lambda.Function(this, 'RelayFunction', {
      runtime: lambda.Runtime.PROVIDED_AL2023,
      architecture: lambda.Architecture.ARM_64,
      handler: 'bootstrap',
      memorySize: 256,
      timeout: cdk.Duration.seconds(30),
      code: lambda.Code.fromBucket(artifactBucket, artifactKey),
      description: versionDescription,
      logGroup: serverlessLogGroup,
      currentVersionOptions: {
        removalPolicy: cdk.RemovalPolicy.RETAIN,
        codeSha256: artifactCodeSha256Base64,
        description: versionDescription,
      },
      environment: {
        RELAY_ENV: 'production',
        RELEASE_REVISION: releaseRevision,
        MIN_CLI_VERSION: minimum,
        RELAY_ARTIFACT_KEY: artifactKey,
        RELAY_ARTIFACT_SHA256: artifactSha256,
        RELAY_DYNAMODB_TABLE: table.tableName,
        RELAY_BLOB_BUCKET: blobBucket.bucketName,
        RELAY_WS_ENDPOINT: `https://${webSocketApi.apiId}.execute-api.${this.region}.${this.urlSuffix}/${wsStageName}`,
        RELAY_TIMER_STATE_MACHINE_ARN: timerStateMachineArn,
        SSM_PARAM_PREFIX: '/agent-access/prod',
        APPLE_BUNDLE_ID: 'com.conncastle.agentaccess',
        APPLE_PRODUCT_ID: 'com.conncastle.agentaccess.pro.yearly',
      },
    });
    this.relayFunction = relayFunction;

    // Least-privilege IAM for RelayFunction (no VPC, no artifact bucket access, scoped SSM/SFN/WS/S3/DDB).
    table.grantReadWriteData(relayFunction);
    blobBucket.grantReadWrite(relayFunction);
    relayFunction.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ['execute-api:ManageConnections'],
        resources: [
          this.formatArn({
            service: 'execute-api',
            resource: webSocketApi.apiId,
            resourceName: `${wsStageName}/POST/@connections/*`,
          }),
          this.formatArn({
            service: 'execute-api',
            resource: webSocketApi.apiId,
            resourceName: `${wsStageName}/DELETE/@connections/*`,
          }),
        ],
      }),
    );
    relayFunction.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ['states:StartExecution'],
        resources: [timerStateMachineArn],
      }),
    );
    relayFunction.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ['ssm:GetParameters', 'ssm:GetParameter'],
        resources: ssmSecretMappings.map((item) =>
          this.formatArn({
            service: 'ssm',
            resource: 'parameter',
            resourceName: item.parameterName.replace(/^\//, ''),
          }),
        ),
      }),
    );

    const relayLiveAlias = new lambda.Alias(this, 'RelayLiveAlias', {
      aliasName: 'live',
      version: relayFunction.currentVersion,
    });
    this.relayLiveAlias = relayLiveAlias;

    const httpDomainName = new apigwv2.DomainName(this, 'ServerlessHttpDomain', {
      domainName: 'api.agent-access.dev',
      certificate: serverlessCertificate,
    });
    const httpApi = new apigwv2.HttpApi(this, 'ServerlessHttpApi', {
      apiName: 'agent-access-http',
      defaultIntegration: new apigwv2Integrations.HttpLambdaIntegration('ServerlessHttpIntegration', relayLiveAlias),
      defaultDomainMapping: {
        domainName: httpDomainName,
      },
    });
    this.httpApi = httpApi;

    webSocketApi.addRoute('$connect', {
      integration: new apigwv2Integrations.WebSocketLambdaIntegration('WsConnectIntegration', relayLiveAlias),
    });
    webSocketApi.addRoute('$default', {
      integration: new apigwv2Integrations.WebSocketLambdaIntegration('WsDefaultIntegration', relayLiveAlias),
    });
    webSocketApi.addRoute('$disconnect', {
      integration: new apigwv2Integrations.WebSocketLambdaIntegration('WsDisconnectIntegration', relayLiveAlias),
    });

    const wsDomainName = new apigwv2.DomainName(this, 'ServerlessWsDomain', {
      domainName: 'ws.agent-access.dev',
      certificate: serverlessCertificate,
    });
    const wsStage = new apigwv2.WebSocketStage(this, 'ServerlessWsStage', {
      webSocketApi,
      stageName: wsStageName,
      autoDeploy: true,
      domainMapping: {
        domainName: wsDomainName,
      },
    });
    const cfnWsStage = wsStage.node.defaultChild as apigwv2.CfnStage;
    cfnWsStage.defaultRouteSettings = {
      dataTraceEnabled: false,
      loggingLevel: 'OFF',
    };

    // 2-state Step Functions Standard TimerMachine: WaitUntil -> EvaluateTimer (RelayFunction:live).
    const waitUntil = new sfn.Wait(this, 'WaitUntil', {
      time: sfn.WaitTime.timestampPath('$.fire_at'),
    });
    const evaluateTimer = new sfnTasks.LambdaInvoke(this, 'EvaluateTimer', {
      lambdaFunction: relayLiveAlias,
      payloadResponseOnly: true,
      retryOnServiceExceptions: false,
    });
    evaluateTimer.addRetry({
      errors: ['States.ALL'],
      interval: cdk.Duration.seconds(2),
      maxAttempts: 3,
      backoffRate: 2.0,
    });

    const timerMachine = new sfn.StateMachine(this, 'TimerMachine', {
      stateMachineName: timerStateMachineName,
      stateMachineType: sfn.StateMachineType.STANDARD,
      definitionBody: sfn.DefinitionBody.fromChainable(waitUntil.next(evaluateTimer)),
    });
    this.timerMachine = timerMachine;

    // Serverless CloudWatch Alarms (DynamoDB read/write throttle alarms already exist on RelayTable).
    const lambdaErrorsAlarm = new cloudwatch.Alarm(this, 'ServerlessLambdaErrorsAlarm', {
      alarmDescription: 'Alerts when serverless RelayFunction emits >= 3 errors in 5 minutes.',
      metric: relayFunction.metricErrors({
        period: cdk.Duration.minutes(5),
        statistic: 'Sum',
      }),
      threshold: 3,
      comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      evaluationPeriods: 1,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    });
    lambdaErrorsAlarm.addAlarmAction(snsAlarmAction);

    const lambdaThrottlesAlarm = new cloudwatch.Alarm(this, 'ServerlessLambdaThrottlesAlarm', {
      alarmDescription: 'Alerts when serverless RelayFunction is throttled.',
      metric: relayFunction.metricThrottles({
        period: cdk.Duration.minutes(5),
        statistic: 'Sum',
      }),
      threshold: 1,
      comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      evaluationPeriods: 1,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    });
    lambdaThrottlesAlarm.addAlarmAction(snsAlarmAction);

    const timerMachineFailedAlarm = new cloudwatch.Alarm(this, 'TimerMachineFailedAlarm', {
      alarmDescription: 'Alerts when Step Functions TimerMachine has failed executions.',
      metric: timerMachine.metricFailed({
        period: cdk.Duration.minutes(5),
        statistic: 'Sum',
      }),
      threshold: 1,
      comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      evaluationPeriods: 1,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    });
    timerMachineFailedAlarm.addAlarmAction(snsAlarmAction);

    const serverlessApnsErrorFilter = new logs.MetricFilter(this, 'ServerlessApnsErrorMetricFilter', {
      logGroup: serverlessLogGroup,
      metricNamespace: 'AgentAccess/ServerlessRelay',
      metricName: 'ApnsErrorCount',
      filterPattern: logs.FilterPattern.stringValue('$.event', '=', 'apns_error'),
      metricValue: '1',
    });
    const serverlessApnsErrorAlarm = new cloudwatch.Alarm(this, 'ServerlessApnsErrorAlarm', {
      alarmDescription: 'Alerts when >= 3 apns_error events occur in serverless relay logs in 5 minutes.',
      metric: serverlessApnsErrorFilter.metric({
        period: cdk.Duration.minutes(5),
        statistic: 'Sum',
      }),
      threshold: 3,
      comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      evaluationPeriods: 1,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    });
    serverlessApnsErrorAlarm.addAlarmAction(snsAlarmAction);

    const serverlessAppleVerifyErrorFilter = new logs.MetricFilter(this, 'ServerlessAppleVerifyErrorMetricFilter', {
      logGroup: serverlessLogGroup,
      metricNamespace: 'AgentAccess/ServerlessRelay',
      metricName: 'AppleVerifyErrorCount',
      filterPattern: logs.FilterPattern.stringValue('$.event', '=', 'apple_verify_error'),
      metricValue: '1',
    });
    const serverlessAppleVerifyErrorAlarm = new cloudwatch.Alarm(this, 'ServerlessAppleVerifyErrorAlarm', {
      alarmDescription: 'Alerts when >= 3 apple_verify_error events occur in serverless relay logs in 5 minutes.',
      metric: serverlessAppleVerifyErrorFilter.metric({
        period: cdk.Duration.minutes(5),
        statistic: 'Sum',
      }),
      threshold: 3,
      comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      evaluationPeriods: 1,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    });
    serverlessAppleVerifyErrorAlarm.addAlarmAction(snsAlarmAction);

    new cdk.CfnOutput(this, 'RelayFunctionName', {
      value: relayFunction.functionName,
    });
    new cdk.CfnOutput(this, 'RelayFunctionAliasArn', {
      value: relayLiveAlias.functionArn,
    });
    new cdk.CfnOutput(this, 'ServerlessLogGroupName', {
      value: serverlessLogGroup.logGroupName,
    });
    new cdk.CfnOutput(this, 'ServerlessHttpApiUrl', {
      value: httpApi.apiEndpoint,
    });
    new cdk.CfnOutput(this, 'ServerlessHttpApiCustomDomainTarget', {
      value: httpDomainName.regionalDomainName,
    });
    new cdk.CfnOutput(this, 'ServerlessWebSocketApiUrl', {
      value: wsStage.url,
    });
    new cdk.CfnOutput(this, 'ServerlessWebSocketApiCustomDomainTarget', {
      value: wsDomainName.regionalDomainName,
    });
    new cdk.CfnOutput(this, 'TimerMachineArn', {
      value: timerMachine.stateMachineArn,
    });
  }
}
