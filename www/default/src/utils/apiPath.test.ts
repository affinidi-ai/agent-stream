import { isConfinedApiPath, pipeApiPath } from './apiPath';

describe('isConfinedApiPath', () => {
  test.each([
    '/api/v1/pipes/support-bot',
    '/api/v1/pipes/support-bot/execute/stream',
    '/api/v1/pipes/..%2Fsecrets%2Fkey-1',
    '/api/v1/pipes/v1.2',
    '/api/v1/pipes/...',
    '/api/v1/metrics?range=../7d',
    '/pipes/support-bot/execute',
  ])('keeps %s', path => {
    expect(isConfinedApiPath(path)).toBe(true);
  });

  test.each([
    '/api/v1/pipes/../secrets/key-1',
    '/api/v1/pipes/..',
    '/api/v1/pipes/./budget',
    '/api/v1/pipes/%2e%2e/secrets/key-1',
    '/api/v1/pipes/%2E./secrets/key-1',
    '/api/v1/pipes/.%2e/secrets/key-1',
    '/api/v1/pipes/..\\secrets\\key-1',
    '/api/v1/pipes/../secrets/key-1?x=1',
  ])('refuses %s', path => {
    expect(isConfinedApiPath(path)).toBe(false);
  });
});

describe('pipeApiPath', () => {
  test('encodes the Surface id so it stays one path segment', () => {
    expect(pipeApiPath('support-bot')).toBe('/api/v1/pipes/support-bot');
    expect(pipeApiPath('support-bot', '/budget')).toBe('/api/v1/pipes/support-bot/budget');
    expect(pipeApiPath('../secrets/key-1')).toBe('/api/v1/pipes/..%2Fsecrets%2Fkey-1');
    expect(isConfinedApiPath(pipeApiPath('../secrets/key-1', '/execute'))).toBe(true);
  });
});
