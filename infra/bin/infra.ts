#!/usr/bin/env node
import * as cdk from 'aws-cdk-lib';
import { AgentAccessStack } from '../lib/agent-access-stack.js';

const account = process.env.CDK_DEFAULT_ACCOUNT?.trim();
const region = process.env.CDK_DEFAULT_REGION?.trim();

if (!account || !region) {
  throw new Error(
    'CDK_DEFAULT_ACCOUNT and CDK_DEFAULT_REGION environment variables must be set before synthesizing or deploying.',
  );
}

const app = new cdk.App();
new AgentAccessStack(app, 'AgentAccessStack', {
  env: { account, region },
});
