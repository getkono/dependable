// Prints what npm's own `semver` answers for generated ranges. To regenerate, from an
// empty directory: npm install semver@7.8.0 && NODE_PATH=node_modules node <this file> > npm.tsv
//
// 7.5.4, 7.7.3 and 7.8.0 answer alike. 7.8.6 also refuses a number after a wildcard, as in
// `1.x.1`, which every other npm in use accepts.
const semver = require('semver')
let seed = 7
const pick = (list) => list[(seed = (seed * 48271) % 2147483647) % list.length]
const N = ['0', '0', '1', '1', '2', '3', '10']
const PRE = ['', '', '', '', '-0', '-alpha', '-alpha.1', '-beta.2', '-rc.10', '-1.x']
const version = () => `${pick(N)}.${pick(N)}.${pick(N)}${pick(PRE)}${pick(['', '', '', '+b1'])}`
const partial = () => pick([version, version, () => pick(N), () => `${pick(N)}.${pick(N)}`,
  () => `${pick(N)}.x`, () => `${pick(N)}.*`, () => `${pick(N)}.${pick(N)}.x`, () => `${pick(N)}.X.X`,
  () => pick(['*', 'x', '']), () => `v${version()}`, () => `=${version()}`, () => `${pick(N)}.x.${pick(N)}`])()
const simple = () => pick(['', '', '^', '^', '~', '~', '>', '>=', '<', '<=', '=', '~>', '^ ', '>= ', '< ', '~ ']) + partial()
const range = () => pick([simple, simple, () => `${simple()} ${simple()}`, () => `${partial()} - ${partial()}`])()
const text = () => pick([range, range, range, () => `${range()} || ${range()}`, () => `${range()}||${range()}`,
  () => pick(['latest', 'not a range', '1.2.3.4', '>1.2.3 <', '||', ' ', '01.2.3', '1.2.3-01', '^^1', '>=1.0.0,<2.0.0', '1.2.3 -2.0.0', '^1.2.3 ||', '6.4.*@dev'])])()
for (let i = 0; i < 4000; i++) {
  const r = text()
  const valid = semver.validRange(r) !== null
  const versions = Array.from({ length: 12 }, () => version())
  console.log([r, valid ? versions.map((v) => (semver.satisfies(v, r) ? '+' : '-') + v).join(' ') : 'invalid'].join('\t'))
}
