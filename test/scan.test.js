import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanSource } from '../src/scan.js';

const ids = (src) => scanSource(src).map((f) => f.rule);

test('flags eval of request data', () => {
  assert.deepEqual(ids('const x = eval(req.body.amount);'), ['code-injection']);
});

test('ignores eval of a constant', () => {
  assert.deepEqual(ids('const x = eval("2 + 2");'), []);
});

test('follows taint through a variable', () => {
  const src = 'const url = req.query.url + "/x";\nneedle.get(url, cb);';
  assert.deepEqual(ids(src), ['ssrf']);
});

test('flags $where built from a template literal', () => {
  assert.deepEqual(ids('find({ $where: `this.id == ${id}` })'), ['nosql-injection']);
});

test('flags SQL built by template literal', () => {
  assert.deepEqual(ids('db.query(`SELECT * FROM users WHERE id = ${id}`)'), ['sql-injection']);
});

test('flags hardcoded secret but not an empty password field', () => {
  assert.deepEqual(ids('const apiKey = "sk_live_abcdef123456";'), ['hardcoded-secret']);
  assert.deepEqual(ids('password: "",'), []);
});

test('flags md5 and autoescape off', () => {
  assert.deepEqual(ids('crypto.createHash("md5")'), ['weak-crypto']);
  assert.deepEqual(ids('autoescape: false'), ['xss-autoescape-off']);
});

test('skips commented-out lines', () => {
  assert.deepEqual(ids('// eval(req.body.x)'), []);
});
