import { apiClient } from './api';

const fetchMock = jest.fn();

beforeEach(() => {
  fetchMock.mockReset();
  fetchMock.mockResolvedValue(
    new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } })
  );
  global.fetch = fetchMock;
});

test('refuses a path that leaves its endpoint without sending it', async () => {
  await expect(
    apiClient.fetch('/api/v1/pipes/../secrets/key-1', { method: 'DELETE' })
  ).rejects.toThrow('Refused a request path that leaves its endpoint');
  await expect(apiClient.get('/pipes/%2e%2e/secrets/key-1')).rejects.toThrow(
    'Refused a request path that leaves its endpoint'
  );
  await expect(apiClient.delete('/pipes/..\\secrets\\key-1')).rejects.toThrow(
    'Refused a request path that leaves its endpoint'
  );
  expect(fetchMock).not.toHaveBeenCalled();
});

test('sends a path that stays on its endpoint', async () => {
  await apiClient.fetch('/api/v1/pipes/..%2Fsecrets%2Fkey-1');
  await apiClient.get('/pipes/support-bot');

  expect(fetchMock).toHaveBeenCalledTimes(2);
  expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/pipes/..%2Fsecrets%2Fkey-1');
  expect(fetchMock.mock.calls[1][0]).toBe('/api/v1/pipes/support-bot');
});
