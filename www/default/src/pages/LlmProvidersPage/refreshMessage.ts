export type RefreshResponse =
  | {
      outcome: 'updated';
      version: string;
      publication_sequence: number;
      providers: number;
      added: number;
      skipped: string[];
      backup: boolean;
    }
  | {
      outcome: 'unchanged';
      version: string;
      publication_sequence: number;
    };

export const REFRESH_CONFIRM =
  'Install the published model list?\n\n' +
  'Models, endpoints and prices of built-in providers are replaced, including changes you made to them. ' +
  'Base URLs and API key settings stay as they are. New providers are added disabled. ' +
  'Keep your own models and prices on the Custom tab. ' +
  'You can roll back to the previous list from the Models page.';

export const ROLLBACK_CONFIRM =
  'Restore the previous built-in model list?\n\n' +
  'Models, endpoints and prices of built-in providers go back to what they were before the last update. ' +
  'Custom models are not changed.';

export const apiErrorText = (message: string): string => {
  const dash = message.indexOf(' - ');
  const tail = dash >= 0 ? message.slice(dash + 3) : message;
  try {
    const parsed = JSON.parse(tail);
    if (parsed && typeof parsed.error === 'string') return parsed.error;
  } catch {
    /* not JSON — fall through */
  }
  return tail || message;
};

export const refreshMessage = (response: RefreshResponse): string => {
  if (response.outcome === 'unchanged') {
    return `Built-in models are already up to date (catalog ${response.version}).`;
  }
  const refreshed = `Built-in models refreshed to catalog ${response.version} — ${response.providers} providers, ${response.added} added disabled.`;
  return response.skipped.length > 0
    ? `${refreshed} Skipped because a custom provider uses the same id: ${response.skipped.join(', ')}.`
    : refreshed;
};
