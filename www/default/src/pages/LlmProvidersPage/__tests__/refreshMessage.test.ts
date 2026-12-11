import { apiErrorText, refreshMessage } from '../refreshMessage';

describe('apiErrorText', () => {
  it('takes the error field from a JSON body after the status', () => {
    expect(apiErrorText('Request failed 409 - {"error":"Refused."}')).toBe('Refused.');
  });

  it('keeps a body that is not JSON', () => {
    expect(apiErrorText('Request failed 502 - Bad Gateway')).toBe('Bad Gateway');
    expect(apiErrorText('Network Error')).toBe('Network Error');
  });
});

describe('refreshMessage', () => {
  it('reports an installed publication with its provider counts', () => {
    expect(
      refreshMessage({
        outcome: 'updated',
        version: '1.0.3',
        publication_sequence: 4,
        providers: 12,
        added: 2,
        skipped: [],
        refused: [],
        backup: true,
      })
    ).toBe('Built-in models refreshed to catalog 1.0.3 — 12 providers, 2 added disabled.');
  });

  it('names the providers skipped for matching a custom provider', () => {
    expect(
      refreshMessage({
        outcome: 'updated',
        version: '1.0.3',
        publication_sequence: 4,
        providers: 12,
        added: 0,
        skipped: ['acme', 'globex'],
        refused: [],
        backup: true,
      })
    ).toBe(
      'Built-in models refreshed to catalog 1.0.3 — 12 providers, 0 added disabled. ' +
        'Skipped because a custom provider uses the same id: acme, globex.'
    );
  });

  it('names the providers left out by the public-address check', () => {
    expect(
      refreshMessage({
        outcome: 'updated',
        version: '1.0.3',
        publication_sequence: 4,
        providers: 12,
        added: 1,
        skipped: [],
        refused: ['initech', 'umbrella'],
        backup: true,
      })
    ).toBe(
      'Built-in models refreshed to catalog 1.0.3 — 12 providers, 1 added disabled. ' +
        'Left out because the base URL did not pass the public-address check: initech, umbrella.'
    );
  });

  it('names skipped and left-out providers together', () => {
    expect(
      refreshMessage({
        outcome: 'updated',
        version: '1.0.3',
        publication_sequence: 4,
        providers: 12,
        added: 0,
        skipped: ['acme'],
        refused: ['initech'],
        backup: true,
      })
    ).toBe(
      'Built-in models refreshed to catalog 1.0.3 — 12 providers, 0 added disabled. ' +
        'Skipped because a custom provider uses the same id: acme. ' +
        'Left out because the base URL did not pass the public-address check: initech.'
    );
  });

  it('reports an unchanged publication without counts', () => {
    const message = refreshMessage({
      outcome: 'unchanged',
      version: '1.0.3',
      publication_sequence: 4,
    });
    expect(message).toBe('Built-in models are already up to date (catalog 1.0.3).');
    expect(message).not.toContain('undefined');
  });
});
