import * as cdk from 'aws-cdk-lib';
import * as acm from 'aws-cdk-lib/aws-certificatemanager';
import * as apigwv2 from 'aws-cdk-lib/aws-apigatewayv2';
import * as apigwv2Integrations from 'aws-cdk-lib/aws-apigatewayv2-integrations';
import * as cloudwatch from 'aws-cdk-lib/aws-cloudwatch';
import * as cwActions from 'aws-cdk-lib/aws-cloudwatch-actions';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as s3 from 'aws-cdk-lib/aws-s3';
import * as sns from 'aws-cdk-lib/aws-sns';
import * as sfn from 'aws-cdk-lib/aws-stepfunctions';
import * as sfnTasks from 'aws-cdk-lib/aws-stepfunctions-tasks';
import { Construct } from 'constructs';

export interface AgentAccessStackProps extends cdk.StackProps {
  /**
   * Optional ACM certificate ARN override covering api.agent-access.dev and
   * ws.agent-access.dev (primarily for tests).
   * When omitted, reads SERVERLESS_ACM_CERTIFICATE_ARN from env or creates a CfnParameter.
   */
  readonly serverlessCertificateArn?: string;
  /**
   * One-time fresh-stack staging mode: creates stateful storage and alerts
   * (RelayTable, AlertTopic, RelayArtifactBucket, RelayBlobBucket) so the
   * operator can upload the pinned Lambda zip before creating RelayFunction.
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
  public readonly alertTopic: sns.Topic;
  public readonly blobBucket: s3.Bucket;
  public readonly artifactBucket: s3.Bucket;
  public readonly relayFunction?: lambda.Function;
  public readonly relayLiveAlias?: lambda.Alias;
  public readonly httpApi?: apigwv2.HttpApi;
  public readonly webSocketApi?: apigwv2.WebSocketApi;
  public readonly timerMachine?: sfn.StateMachine;
  public readonly serverlessLogGroup?: logs.LogGroup;

  constructor(scope: Construct, id: string, props: AgentAccessStackProps) {
    super(scope, id, props);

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

    const alertTopic = new sns.Topic(this, 'AlertTopic', {
      displayName: 'Agent Access Relay Alerts',
    });
    this.alertTopic = alertTopic;
    const snsAlarmAction = new cwActions.SnsAction(alertTopic);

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

    new cdk.CfnOutput(this, 'DynamoTableName', {
      value: table.tableName,
    });
    new cdk.CfnOutput(this, 'AlertTopicArn', {
      value: alertTopic.topicArn,
    });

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

    const ssmParameterNames = [
      '/agent-access/prod/apns-key-p8',
      '/agent-access/prod/apns-key-id',
      '/agent-access/prod/apple-team-id',
      '/agent-access/prod/appstore-key-p8',
      '/agent-access/prod/appstore-key-id',
      '/agent-access/prod/appstore-issuer-id',
      '/agent-access/prod/siwa-key-p8',
      '/agent-access/prod/siwa-key-id',
    ];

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
        resources: ssmParameterNames.map((parameterName) =>
          this.formatArn({
            service: 'ssm',
            resource: 'parameter',
            resourceName: parameterName.replace(/^\//, ''),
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
