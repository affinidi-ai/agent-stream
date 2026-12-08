import { ApiError, apiClient } from './api';

const fetchMock = jest.fn();

beforeEach(() => {
  fetchMock.mockReset();
  global.fetch = fetchMock;
  jest.spyOn(console, 'error').mockImplementation(() => {});
});

afterEach(() => jest.restoreAllMocks());

const respond = (status: number, body: string, statusText = '') =>
  new Response(body, { status, statusText });

const failure = async (request: () => Promise<unknown>): Promise<unknown> => {
  try {
    await request();
  } catch (err) {
    return err;
  }
  throw new Error('the request did not fail');
};

describe('ApiError', () => {
  it('carries the status, the code and the body of a JSON error, with the usual message', async () => {
    const body = JSON.stringify({
      code: 'mediator_access_refused',
      did: 'did:peer:2.test',
      message: 'The mediator still refuses this DID.',
    });
    fetchMock.mockResolvedValue(respond(409, body));

    const err = await failure(() => apiClient.post('/connection-points/cp-1/continue', {}));

    expect(err).toBeInstanceOf(ApiError);
    expect(err).toBeInstanceOf(Error);
    const apiError = err as ApiError;
    expect(apiError.message).toBe('The mediator still refuses this DID. (409)');
    expect(apiError.status).toBe(409);
    expect(apiError.code).toBe('mediator_access_refused');
    expect(apiError.body).toBe(body);
  });

  it('keeps the message of a plain-text error and has no code', async () => {
    fetchMock.mockResolvedValue(respond(410, 'The invitation has expired; create a new one'));

    const err = (await failure(() => apiClient.get('/connection-points/cp-1'))) as ApiError;

    expect(err.message).toBe('The invitation has expired; create a new one (410)');
    expect(err.status).toBe(410);
    expect(err.code).toBeUndefined();
    expect(err.body).toBe('The invitation has expired; create a new one');
  });

  it('falls back to the status text for an empty body', async () => {
    fetchMock.mockResolvedValue(respond(502, '', 'Bad Gateway'));

    const err = (await failure(() => apiClient.get('/x'))) as ApiError;

    expect(err.message).toBe('Bad Gateway (502)');
    expect(err.body).toBeUndefined();
  });

  it('ignores a code that is not a string', () => {
    expect(new ApiError('x', 400, JSON.stringify({ code: 7 })).code).toBeUndefined();
    expect(new ApiError('x', 400, 'null').code).toBeUndefined();
    expect(new ApiError('x', 400, '[1]').code).toBeUndefined();
  });
});
