// What the construct makes of its webhook receiver, synthesized (nothing is deployed). Run with `npm test`.
import { App, Stack } from 'aws-cdk-lib';
import { Match, Template } from 'aws-cdk-lib/assertions';
import type * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { MadAuthServer, changesEmails, sendsSignInHints, signsRs256, signsWebhooksWithIam, signsWebhooksWithKey } from '../lib/madauth-server.js';

const MAILER_URL = 'https://abcdefghijklmnopqrstuvwxyz012345.lambda-url.eu-central-1.on.aws/';
// This repository's server, which signs with AWS IAM whatever its version says.
const SERVER_DIR = fileURLToPath(new URL('../../../packages/server', import.meta.url));

function synth(receiver?: (stack: Stack) => lambda.IFunction, serverPackageDir: string | null = SERVER_DIR, rs256Signing?: boolean) {
  // Not bundled: the functions' code doesn't matter here.
  const app = new App({ context: { 'aws:cdk:bundling-stacks': [] } });
  const stack = new Stack(app, 'Test', { env: { account: '123456789012', region: 'eu-central-1' } });
  const awsIamReceiver = receiver?.(stack);
  const server = new MadAuthServer(stack, 'MadAuth', { issuer: 'https://example.com', webhook: { url: MAILER_URL, awsIamReceiver }, serverPackageDir: serverPackageDir ?? undefined, rs256Signing });
  const template = Template.fromStack(stack);
  const roleId = stack.getLogicalId(server.role.node.defaultChild as iam.CfnRole);
  return { stack, server, template, roleId };
}

/** The environment variables of the server function. */
function serverEnvironment(template: Template): Record<string, unknown> {
  const functions = Object.values(template.findResources('AWS::Lambda::Function', { Properties: { Environment: { Variables: { MADAUTH_KEY_SERVICE: 'aws-kms' } } } }));
  assert.equal(functions.length, 1);
  return functions[0].Properties.Environment.Variables;
}

/** The statements of the server role's policies. */
function serverStatements(template: Template, roleId: string): Record<string, unknown>[] {
  return Object.values(template.findResources('AWS::IAM::Policy', { Properties: { Roles: [{ Ref: roleId }] } })).flatMap(
    (policy) => policy.Properties.PolicyDocument.Statement,
  );
}

test('an AWS_IAM receiver: the server signs with its role, may invoke the URL, and the deploy checks for a webhook secret', () => {
  const { stack, template, roleId } = synth((scope) => {
    const mailer = new lambda.Function(scope, 'Mailer', {
      runtime: lambda.Runtime.NODEJS_22_X,
      handler: 'index.handler',
      code: lambda.Code.fromInline('export const handler = async () => ({ statusCode: 204 });'),
    });
    mailer.addFunctionUrl({ authType: lambda.FunctionUrlAuthType.AWS_IAM });
    return mailer;
  });
  const mailerId = stack.getLogicalId(stack.node.findChild('Mailer').node.defaultChild as lambda.CfnFunction);
  const mailerArn = { 'Fn::GetAtt': [mailerId, 'Arn'] };

  assert.deepEqual(
    { WEBHOOK_URL: serverEnvironment(template).WEBHOOK_URL, WEBHOOK_AUTH: serverEnvironment(template).WEBHOOK_AUTH },
    { WEBHOOK_URL: MAILER_URL, WEBHOOK_AUTH: 'aws-iam' },
  );
  // Both actions, each limited to the Function URL with AWS_IAM auth, on the receiver only; in its policy, not the receiver's.
  const invokes = serverStatements(template, roleId).filter((statement) => String(statement.Action).startsWith('lambda:'));
  assert.deepEqual(invokes, [
    { Action: 'lambda:InvokeFunctionUrl', Effect: 'Allow', Resource: mailerArn, Condition: { StringEquals: { 'lambda:FunctionUrlAuthType': 'AWS_IAM' } } },
    { Action: 'lambda:InvokeFunction', Effect: 'Allow', Resource: mailerArn, Condition: { Bool: { 'lambda:InvokedViaFunctionUrl': true } } },
  ]);
  const mailerPermissions = Object.values(template.findResources('AWS::Lambda::Permission')).filter((permission) => JSON.stringify(permission).includes(mailerId));
  assert.deepEqual(mailerPermissions, []);
  template.hasResourceProperties('AWS::Lambda::Url', { AuthType: 'AWS_IAM', TargetFunctionArn: mailerArn });

  // The key manager fails the deploy while <secretsPath>/WEBHOOK_SECRET or WEBHOOK_PREVIOUS_SECRET exists; the new property makes it check again.
  template.hasResourceProperties('Custom::MadAuthKmsKeys', { Deployment: 'example-com', WebhookAuth: 'aws-iam' });
  template.hasResourceProperties('AWS::Lambda::Function', {
    Environment: {
      Variables: {
        SIGNING_KEY_PARAMETER: '/madauth/MADAUTH_SIGNING_KEY',
        WEBHOOK_SECRET_PARAMETER: '/madauth/WEBHOOK_SECRET',
        WEBHOOK_PREVIOUS_SECRET_PARAMETER: '/madauth/WEBHOOK_PREVIOUS_SECRET',
      },
    },
  });
  template.hasResourceProperties('AWS::IAM::Policy', {
    PolicyDocument: {
      Statement: Match.arrayWith([
        {
          Action: 'ssm:GetParameters',
          Effect: 'Allow',
          Resource: [
            { 'Fn::Join': ['', ['arn:', { Ref: 'AWS::Partition' }, ':ssm:eu-central-1:123456789012:parameter/madauth/MADAUTH_SIGNING_KEY']] },
            { 'Fn::Join': ['', ['arn:', { Ref: 'AWS::Partition' }, ':ssm:eu-central-1:123456789012:parameter/madauth/WEBHOOK_SECRET']] },
            { 'Fn::Join': ['', ['arn:', { Ref: 'AWS::Partition' }, ':ssm:eu-central-1:123456789012:parameter/madauth/WEBHOOK_PREVIOUS_SECRET']] },
          ],
        },
      ]),
    },
  });
  template.hasOutput('*', { Value: { 'Fn::GetAtt': [roleId, 'Arn'] } });
});

test('an AWS_IAM receiver deployed elsewhere, by its ARN (webhookFunctionArn in cdk.json)', () => {
  const arn = 'arn:aws:lambda:eu-central-1:123456789012:function:madauth-mailer';
  const { template, roleId } = synth((scope) => lambda.Function.fromFunctionArn(scope, 'Mailer', arn));

  assert.equal(serverEnvironment(template).WEBHOOK_AUTH, 'aws-iam');
  assert.deepEqual(
    serverStatements(template, roleId)
      .filter((statement) => String(statement.Action).startsWith('lambda:'))
      .map((statement) => [statement.Action, statement.Resource]),
    [
      ['lambda:InvokeFunctionUrl', arn],
      ['lambda:InvokeFunction', arn],
    ],
  );
});

test('a receiver with the webhook secret, as before: no AWS IAM and no check for the secret', () => {
  const { template, roleId } = synth();

  assert.equal(serverEnvironment(template).WEBHOOK_AUTH, undefined);
  assert.deepEqual(
    serverStatements(template, roleId).filter((statement) => String(statement.Action).startsWith('lambda:')),
    [],
  );
  template.hasResourceProperties('Custom::MadAuthKmsKeys', { Deployment: 'example-com', WebhookAuth: Match.absent() });
  template.hasResourceProperties('AWS::Lambda::Function', {
    Environment: {
      Variables: { SIGNING_KEY_PARAMETER: '/madauth/MADAUTH_SIGNING_KEY', WEBHOOK_SECRET_PARAMETER: Match.absent(), WEBHOOK_PREVIOUS_SECRET_PARAMETER: Match.absent() },
    },
  });
});

test('a receiver of Standard Webhooks signatures: the key manager creates the Ed25519 webhook key (v1a), and the server may sign with it', () => {
  const { template, roleId } = synth();
  // The new property runs the setup again on the first deploy of this template version, for a deployment from before.
  template.hasResourceProperties('Custom::MadAuthKmsKeys', { Deployment: 'example-com', WebhookKey: 'ed25519' });
  template.hasResourceProperties('AWS::Lambda::Function', { Environment: { Variables: { SIGNING_KEY_PARAMETER: '/madauth/MADAUTH_SIGNING_KEY', WEBHOOK_KEY: 'true' } } });
  // kms:Sign and kms:GetPublicKey on the keys under the deployment's aliases, the webhook key among them.
  const kms = serverStatements(template, roleId).find((statement) => Array.isArray(statement.Action) && statement.Action.includes('kms:Sign'));
  assert.deepEqual(kms, {
    Action: ['kms:GetPublicKey', 'kms:Sign', 'kms:GenerateMac', 'kms:Encrypt', 'kms:Decrypt'],
    Effect: 'Allow',
    Resource: '*',
    Condition: { 'ForAnyValue:StringLike': { 'kms:ResourceAliases': 'alias/madauth/example-com/*' } },
  });

  // With an AWS_IAM receiver, or without a webhook, there is none.
  const { template: iam } = synth((scope) => lambda.Function.fromFunctionArn(scope, 'Mailer', 'arn:aws:lambda:eu-central-1:123456789012:function:madauth-mailer'));
  iam.hasResourceProperties('Custom::MadAuthKmsKeys', { WebhookKey: Match.absent() });
  iam.hasResourceProperties('AWS::Lambda::Function', { Environment: { Variables: { SIGNING_KEY_PARAMETER: '/madauth/MADAUTH_SIGNING_KEY', WEBHOOK_KEY: Match.absent() } } });
  const app = new App({ context: { 'aws:cdk:bundling-stacks': [] } });
  const stack = new Stack(app, 'NoWebhook', { env: { account: '123456789012', region: 'eu-central-1' } });
  new MadAuthServer(stack, 'MadAuth', { issuer: 'https://example.com', serverPackageDir: SERVER_DIR });
  Template.fromStack(stack).hasResourceProperties('Custom::MadAuthKmsKeys', { WebhookKey: Match.absent() });

  // An installed server that can't sign with it gets none (it signs with WEBHOOK_SECRET alone), and the synth goes on.
  assert.equal(signsWebhooksWithKey('0.7.4'), false);
  assert.equal(signsWebhooksWithKey('0.7.5-beta.1'), false);
  assert.equal(signsWebhooksWithKey('0.7.5'), true);
  assert.equal(signsWebhooksWithKey('0.8.0'), true);
  const entry = import.meta.resolve('@madauth/server/aws-kms');
  const installed = (JSON.parse(readFileSync(new URL('../package.json', entry), 'utf8')) as { version: string }).version;
  synth(undefined, null).template.hasResourceProperties('Custom::MadAuthKmsKeys', { WebhookKey: signsWebhooksWithKey(installed) ? 'ed25519' : Match.absent() });
});

test('rs256Signing: the key manager creates the RS256 key too, and the deploy that turns it on runs the setup again', () => {
  const { template } = synth(undefined, SERVER_DIR, true);
  template.hasResourceProperties('Custom::MadAuthKmsKeys', { Deployment: 'example-com', Rs256Signing: 'true' });
  template.hasResourceProperties('AWS::Lambda::Function', { Environment: { Variables: { SIGNING_KEY_PARAMETER: '/madauth/MADAUTH_SIGNING_KEY', RS256_SIGNING: 'true' } } });
  // Without it, nothing of this is in the template.
  const { template: without } = synth();
  without.hasResourceProperties('Custom::MadAuthKmsKeys', { Deployment: 'example-com', Rs256Signing: Match.absent() });
  without.hasResourceProperties('AWS::Lambda::Function', { Environment: { Variables: { SIGNING_KEY_PARAMETER: '/madauth/MADAUTH_SIGNING_KEY', RS256_SIGNING: Match.absent() } } });

  // It needs a server with the key; the installed package is checked (synth without serverPackageDir).
  assert.equal(signsRs256('0.7.1'), false);
  assert.equal(signsRs256('0.7.2-beta.1'), false);
  assert.equal(signsRs256('0.7.2'), true);
  assert.equal(signsRs256('0.8.0-beta.1'), true);
  assert.equal(signsRs256('1.0.0'), true);
  const entry = import.meta.resolve('@madauth/server/aws-kms');
  const installed = (JSON.parse(readFileSync(new URL('../package.json', entry), 'utf8')) as { version: string }).version;
  if (signsRs256(installed)) {
    assert.doesNotThrow(() => synth(undefined, null, true));
  } else {
    assert.throws(() => synth(undefined, null, true), { message: new RegExp(`rs256Signing needs madAuth 0\\.7\\.2 or newer.*@madauth/server ${installed.replaceAll('.', '\\.')} is installed`) });
  }
});

test('an AWS_IAM receiver needs an installed server that knows WEBHOOK_AUTH', () => {
  assert.equal(signsWebhooksWithIam('0.6.0-beta.1'), false);
  assert.equal(signsWebhooksWithIam('0.6.0-beta.2'), false);
  assert.equal(signsWebhooksWithIam('0.6.0'), false);
  assert.equal(signsWebhooksWithIam('0.7.0-beta.1'), true);

  // The installed package, not this repository's (synth without serverPackageDir).
  const entry = import.meta.resolve('@madauth/server/aws-kms');
  const installed = (JSON.parse(readFileSync(new URL('../package.json', entry), 'utf8')) as { version: string }).version;
  const receiver = (scope: Stack) => lambda.Function.fromFunctionArn(scope, 'Mailer', 'arn:aws:lambda:eu-central-1:123456789012:function:madauth-mailer');
  if (signsWebhooksWithIam(installed)) {
    assert.doesNotThrow(() => synth(receiver, null));
  } else {
    assert.throws(() => synth(receiver, null), { message: new RegExp(`needs a madAuth server newer than 0\\.6\\.0,.*@madauth/server ${installed.replaceAll('.', '\\.')} is installed`) });
  }
  // Without AWS IAM, any version does.
  assert.doesNotThrow(() => synth(undefined, null));
});

test('the table deletes the items of expired sessions by their `ttl`', () => {
  const { template } = synth();
  template.hasResourceProperties('AWS::DynamoDB::Table', { TimeToLiveSpecification: { AttributeName: 'ttl', Enabled: true } });
});

test('the default events are the e-mails of e-mail & password sign-in, of changing the address and of the sign-in hint', () => {
  const { template } = synth();

  assert.deepEqual(String(serverEnvironment(template).WEBHOOK_EVENTS).split(','), [
    'email.send_verification',
    'email.send_password_reset',
    'email.send_already_registered',
    'email.send_password_reset_no_password',
    'email.send_email_change',
    'email.send_email_changed',
    'email.send_sign_in_hint',
    'email.send_no_account',
  ]);
});

test('an installed server before 0.7.14 does not get the types of changing the address, on which it would not start', () => {
  assert.equal(changesEmails('0.7.13'), false);
  assert.equal(changesEmails('0.7.14-beta.1'), false);
  assert.equal(changesEmails('0.7.14'), true);
  assert.equal(changesEmails('0.8.0'), true);
  const entry = import.meta.resolve('@madauth/server/aws-kms');
  const installed = (JSON.parse(readFileSync(new URL('../package.json', entry), 'utf8')) as { version: string }).version;

  const events = String(serverEnvironment(synth(undefined, null).template).WEBHOOK_EVENTS).split(',');

  assert.equal(events.includes('email.send_email_change') && events.includes('email.send_email_changed'), changesEmails(installed));
  assert.ok(events.includes('email.send_verification'));
});

test('an installed server before 0.7.18 does not get the types of the sign-in hint, on which it would not start', () => {
  assert.equal(sendsSignInHints('0.7.17'), false);
  assert.equal(sendsSignInHints('0.7.18-beta.1'), false);
  assert.equal(sendsSignInHints('0.7.18'), true);
  assert.equal(sendsSignInHints('0.8.0'), true);
  const entry = import.meta.resolve('@madauth/server/aws-kms');
  const installed = (JSON.parse(readFileSync(new URL('../package.json', entry), 'utf8')) as { version: string }).version;

  const events = String(serverEnvironment(synth(undefined, null).template).WEBHOOK_EVENTS).split(',');

  assert.equal(events.includes('email.send_sign_in_hint') && events.includes('email.send_no_account'), sendsSignInHints(installed));
  assert.ok(events.includes('email.send_verification'));
});
