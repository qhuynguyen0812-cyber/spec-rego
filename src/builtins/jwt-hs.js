// The signed input is the original pair of encoded sections, including the dot.
// Verification checks the MAC only. Interpreting the claims is a separate operation.
import { decodedSection, sectionBytes, sections } from '../core/jwt-token.js';
import { operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';
import { hmac } from './hmac.js';

function matches(actual, expected) {
  if (actual.length !== expected.length) return false;
  let difference = 0;
  for (let i = 0; i < expected.length; i++) difference |= actual[i] ^ expected[i];
  return difference === 0;
}

for (const bits of [256, 384, 512]) {
  const name = 'io.jwt.verify_hs' + bits;
  defineBuiltin(name, {
    fn([jwt, key], ctx) {
      const token = operandOf(name, 1, jwt, 'string');
      const secret = operandOf(name, 2, key, 'string');
      const [header, payload, signature] = sections(name, token);
      // Validate the encoding before extracting bytes. A string conversion
      // would lose arbitrary binary data in a MAC.
      decodedSection(ctx, signature, '');
      const expected = hmac('sha' + bits, secret, header + '.' + payload);
      return matches(sectionBytes(signature), expected);
    },
  });
}
