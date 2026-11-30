import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';
import LlmProvidersPage from '../LlmProvidersPage';
import { apiClient } from '../../api';

jest.mock('../../api', () => ({
  apiClient: {
    get: jest.fn(),
    post: jest.fn(),
    put: jest.fn(),
    delete: jest.fn(),
  },
}));

const mockGet = apiClient.get as jest.Mock;
const mockPost = apiClient.post as jest.Mock;

const ROLLBACK = 'llm-refresh-rollback';

const serve = (rollbackAvailable: boolean) => {
  mockGet.mockImplementation((url: string) => {
    if (url === '/llm-providers/refresh') {
      return Promise.resolve({
        data: { available: true, rollback_available: rollbackAvailable },
      });
    }
    if (url === '/llm-providers/custom') {
      return Promise.resolve({ data: { raw: '', providers: [] } });
    }
    return Promise.resolve({ data: { providers: [] } });
  });
};

const renderPage = () =>
  render(
    <MemoryRouter>
      <LlmProvidersPage />
    </MemoryRouter>
  );

describe('LlmProvidersPage', () => {
  let confirmSpy: jest.SpyInstance;

  beforeEach(() => {
    jest.clearAllMocks();
    confirmSpy = jest.spyOn(window, 'confirm');
  });

  afterEach(() => {
    confirmSpy.mockRestore();
  });

  it('has no refresh button, even when refresh is configured', async () => {
    serve(true);
    renderPage();

    expect(await screen.findByTestId(ROLLBACK)).toBeInTheDocument();
    expect(screen.queryByTestId('llm-refresh-builtin')).not.toBeInTheDocument();
    expect(screen.queryByText('Refresh Builtin Models')).not.toBeInTheDocument();
  });

  it('hides rollback when no backup exists', async () => {
    serve(false);
    renderPage();

    await waitFor(() => expect(mockGet).toHaveBeenCalledWith('/llm-providers/refresh'));
    expect(screen.queryByTestId(ROLLBACK)).not.toBeInTheDocument();
  });

  it('does not roll back when the confirmation is cancelled', async () => {
    serve(true);
    confirmSpy.mockReturnValue(false);
    renderPage();

    fireEvent.click(await screen.findByTestId(ROLLBACK));

    expect(confirmSpy).toHaveBeenCalled();
    expect(mockPost).not.toHaveBeenCalled();
  });

  it('rolls back after confirmation and hides the button', async () => {
    serve(true);
    confirmSpy.mockReturnValue(true);
    mockPost.mockResolvedValue({ data: { providers: 12, restored: true } });
    renderPage();

    fireEvent.click(await screen.findByTestId(ROLLBACK));

    expect(mockPost).toHaveBeenCalledWith('/llm-providers/refresh/rollback');
    expect(await screen.findByTestId('llm-refresh-msg')).toHaveTextContent(
      'Restored the previous built-in catalog — 12 providers.'
    );
    expect(screen.queryByTestId(ROLLBACK)).not.toBeInTheDocument();
  });

  it('keeps rollback and shows the error when it fails', async () => {
    serve(true);
    confirmSpy.mockReturnValue(true);
    mockPost.mockRejectedValue(
      new Error('HTTP 404 - {"error":"no llm.json.bak backup is available to restore"}')
    );
    renderPage();

    fireEvent.click(await screen.findByTestId(ROLLBACK));

    expect(await screen.findByTestId('llm-refresh-msg')).toHaveTextContent(
      'no llm.json.bak backup is available to restore'
    );
    expect(screen.getByTestId(ROLLBACK)).toBeInTheDocument();
  });
});
