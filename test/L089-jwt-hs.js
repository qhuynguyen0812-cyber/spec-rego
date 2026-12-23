import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { createHmac } from 'node:crypto';
import { test } from 'node:test';
import { rego } from '../src/index.js';

function verify(bits, token, key, strict = true) {
  const query = 'answer := io.jwt.verify_hs' + bits + '(input[0], input[1])';
  const input = JSON.stringify([token, key]);
  return JSON.parse(rego({ query, input, strict }))[0]?.bindings.answer;
}

for (const bits of [256, 384, 512]) {
  test('HS' + bits + ' checks the encoded bytes, including with a long UTF-8 key', () => {
    const header = Buffer.from(JSON.stringify({ alg: 'HS' + bits })).toString('base64url');
    const body = Buffer.from('{ "item": "🍎" }').toString('base64url');
    const data = header + '.' + body;
    const key = 'test-only-đ'.repeat(20);
    const tag = createHmac('sha' + bits, key).update(data).digest('base64url');
    assert.equal(verify(bits, data + '.' + tag, key), true);
    assert.equal(verify(bits, data + '.' + tag, 'other'), false);
    assert.equal(verify(bits, header + '.e30.' + tag, key), false);
    assert.equal(verify(bits, data + '.', key), false);
  });
}

test('both operand types are checked before splitting', () => {
  assert.throws(() => verify(256, 1, null), /operand 1 must be string/);
  assert.throws(() => verify(384, 'one', []), /operand 2 must be string/);
});

test('encoding failures remain distinct from a well-formed nonmatching signature', () => {
  assert.throws(() => verify(256, 'one', ''), /encoded JWT had no period separators/);
  assert.throws(() => verify(384, 'a.b.c.d', ''), /encoded JWT must have 3 sections, found 4/);
  assert.throws(() => verify(512, 'a.b.c', ''), /io\.jwt\.verify_hs512: illegal base64url string: c/);
  assert.equal(verify(256, 'a.b.c', '', false), undefined);
  assert.equal(verify(256, 'a.b.YQ', '', false), false);
});
