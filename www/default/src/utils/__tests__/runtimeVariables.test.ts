import { apiClient } from '../../api';
import { clearRuntimeVariablesCache, getRuntimeVariablesForCategory } from '../runtimeVariables';

jest.mock('../../api', () => ({
  apiClient: {
    get: jest.fn(),
  },
}));

const mockGet = apiClient.get as jest.Mock;

describe('runtime variables while the server cannot list them', () => {
  beforeEach(() => {
    clearRuntimeVariablesCache();
    mockGet.mockRejectedValue(new Error('the server cannot be reached'));
    jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    jest.spyOn(console, 'log').mockImplementation(() => undefined);
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('offers the trace values a Surface event fills', async () => {
    const variables = await getRuntimeVariablesForCategory('pipe');

    expect(Object.keys(variables)).toEqual(
      expect.arrayContaining(['TRACE_ID', 'SPAN_ID', 'PARENT_SPAN_ID', 'TRACE_SOURCE'])
    );
  });
});
