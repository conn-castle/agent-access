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

const semverRe = /^(0|[1-9]\d*)(\.(0|[1-9]\d*)){2}$/;
const sha1Re = /^[a-f0-9]{40}$/;
const sha256HexRe = /^[a-f0-9]{64}$/;
const artifactKeyRe = /^[A-Za-z0-9][A-Za-z0-9._/-]*\.zip$/;

const {
  RELAY_IMAGE_DIGEST,
  ECS_RELEASE_REVISION,
  ECS_MIN_CLI_VERSION,
  RELAY_BOOTSTRAP_BUCKETS_ONLY,
  RELAY_ARTIFACT_KEY,
  RELAY_ARTIFACT_SHA256,
  RELEASE_REVISION,
  MIN_CLI_VERSION,
} = process.env;

if (!RELAY_IMAGE_DIGEST || !/^sha256:[a-f0-9]{64}$/.test(RELAY_IMAGE_DIGEST) ||
    !ECS_RELEASE_REVISION || !sha1Re.test(ECS_RELEASE_REVISION) ||
    ECS_MIN_CLI_VERSION === undefined || (ECS_MIN_CLI_VERSION !== '' && !semverRe.test(ECS_MIN_CLI_VERSION))) {
  throw new Error('Pin live RELAY_IMAGE_DIGEST, ECS_RELEASE_REVISION and ECS_MIN_CLI_VERSION before synth. See RELEASE.md.');
}

const bootstrapBucketsOnly = RELAY_BOOTSTRAP_BUCKETS_ONLY === '1';
if (!bootstrapBucketsOnly) {
  if (!RELAY_ARTIFACT_KEY || !artifactKeyRe.test(RELAY_ARTIFACT_KEY) || RELAY_ARTIFACT_KEY.includes('..') ||
      !RELAY_ARTIFACT_SHA256 || !sha256HexRe.test(RELAY_ARTIFACT_SHA256) ||
      !RELEASE_REVISION || !sha1Re.test(RELEASE_REVISION) ||
      MIN_CLI_VERSION === undefined || (MIN_CLI_VERSION !== '' && !semverRe.test(MIN_CLI_VERSION))) {
    throw new Error('Pin live RELAY_ARTIFACT_KEY, RELAY_ARTIFACT_SHA256, RELEASE_REVISION and MIN_CLI_VERSION before synth (or set RELAY_BOOTSTRAP_BUCKETS_ONLY=1 for first-deploy bucket staging). See RELEASE.md.');
  }
}

const app = new cdk.App();
new AgentAccessStack(app, 'AgentAccessStack', {
  env: { account, region },
  imageDigest: RELAY_IMAGE_DIGEST,
  ecsReleaseRevision: ECS_RELEASE_REVISION,
  ecsMinimum: ECS_MIN_CLI_VERSION,
  bootstrapBucketsOnly,
  artifactKey: RELAY_ARTIFACT_KEY,
  artifactSha256: RELAY_ARTIFACT_SHA256,
  releaseRevision: RELEASE_REVISION,
  minimum: MIN_CLI_VERSION,
});
