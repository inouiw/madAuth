// Merges Dependabot's compatible security updates and then releases madAuth's next patch version with them (see
// docs/releasing.md). Run every hour by .github/workflows/security-updates.yml on main; each run does the next step
// it can and leaves the rest to the next one, so it keeps no state. rules.mjs and github.mjs are the same files as in
// openupstream/openupstream: change both.
//
//   DRY_RUN=1 node scripts/security-updates/run.mjs    says what it would do
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

import { assertPublished, change, checksOf, mergeSecurityUpdates, newestTag, run, securityUpdatesSince } from './github.mjs';
import { checksProblem, nextPatch } from './rules.mjs';

const repo = process.env.GITHUB_REPOSITORY ?? 'inouiw/madAuth';
const requiredChecks = ['test (22)', 'test (24)', 'docker'];

const release = () => {
  // On main only CI decides: a deploy that waits or this very run are checks of the commit too.
  const headProblem = checksProblem(
    checksOf(repo, run('git', 'rev-parse', 'HEAD')).filter(({ name }) => requiredChecks.includes(name)),
    requiredChecks,
  );
  if (headProblem) return console.log(`No release now: on main, ${headProblem.reason}.`);

  const tag = newestTag('v');
  const released = tag.slice(1);
  assertPublished(tag, '@madauth/server', released);
  const updates = securityUpdatesSince(repo, tag);
  if (updates.length === 0) return console.log(`No security update since ${tag}.`);

  const current = JSON.parse(readFileSync('packages/server/package.json', 'utf8')).version;
  const next = nextPatch(current);
  if (current !== released || !next) {
    throw new Error(`main has version ${current}, the last release is ${released}: release the security updates by hand`);
  }
  // `npm version` would install the dependencies, and run their install scripts next to the App's token.
  const env = { ...process.env, npm_config_package_lock_only: 'true', npm_config_ignore_scripts: 'true' };
  change(`Release ${next} with ${updates.map(({ number }) => `#${number}`).join(', ')}`, () =>
    execFileSync('bash', ['scripts/release.sh', next, '--yes'], { stdio: 'inherit', env }),
  );
};

const merged = mergeSecurityUpdates({ repo, requiredChecks, mergeFlags: ['--squash'], limit: 1 });
// The updates that can merge are released together, by the first run that has none left to merge.
if (merged > 0) console.log('No release in this run: an update was just merged.');
else release();
