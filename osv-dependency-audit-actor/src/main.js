import { Actor } from 'apify';
import { collect, audit } from './osv.js';

await Actor.init();
const input = (await Actor.getInput()) || {};
const pkgs = collect(input);
if (!pkgs.length) {
  await Actor.fail('No packages found. Provide packages, packageJson, packageLock or requirementsTxt.');
} else {
  const { rows, summary } = await audit(pkgs, { minSeverity: input.minSeverity || '' });
  const vulnerable = summary.filter((s) => s.vulnerabilities);
  if (input.outputMode === 'packages') await Actor.pushData(vulnerable);
  else await Actor.pushData(rows);
  await Actor.setValue('SUMMARY', { checked: pkgs.length, vulnerablePackages: vulnerable.length, vulnerabilities: rows.length, upgrades: vulnerable });
  console.log('Checked ' + pkgs.length + ' packages, ' + vulnerable.length + ' vulnerable, ' + rows.length + ' advisories.');
  await Actor.exit();
}
