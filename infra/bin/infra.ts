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

const {
  RELAY_IMAGE_DIGEST,
  RELAY_ARTIFACT_KEY,
  RELAY_ARTIFACT_SHA256,
  RELEASE_REVISION,
  MIN_CLI_VERSION,
} = process.env;
if (!RELAY_IMAGE_DIGEST || !/^sha256:[a-f0-9]{64}$/.test(RELAY_IMAGE_DIGEST) ||
    !RELAY_ARTIFACT_KEY || !/^[A-Za-z0-9][A-Za-z0-9._/-]*\.zip$/.test(RELAY_ARTIFACT_KEY) || RELAY_ARTIFACT_KEY.includes('..') ||
    !RELAY_ARTIFACT_SHA256 || !/^[a-f0-9]{64}$/.test(RELAY_ARTIFACT_SHA256) ||
    !RELEASE_REVISION || !/^[a-f0-9]{40}$/.test(RELEASE_REVISION) ||
    MIN_CLI_VERSION === undefined || (MIN_CLI_VERSION !== '' && !/^(0|[1-9]\d*)(\.(0|[1-9]\d*)){2}$/.test(MIN_CLI_VERSION))) {
  throw new Error('Pin live RELAY_IMAGE_DIGEST, RELAY_ARTIFACT_KEY, RELAY_ARTIFACT_SHA256, RELEASE_REVISION and MIN_CLI_VERSION before synth. See RELEASE.md.');
}

const app = new cdk.App();
new AgentAccessStack(app, 'AgentAccessStack', {
  env: { account, region },
  imageDigest: RELAY_IMAGE_DIGEST,
  artifactKey: RELAY_ARTIFACT_KEY,
  artifactSha256: RELAY_ARTIFACT_SHA256,
  releaseRevision: RELEASE_REVISION,
  minimum: MIN_CLI_VERSION,
});
