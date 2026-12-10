export type RefreshResponse =
  | {
      outcome: 'updated';
      version: string;
      publication_sequence: number;
      providers: number;
      added: number;
      skipped: string[];
      refused: string[];
      backup: boolean;
    }
  | {
      outcome: 'unchanged';
      version: string;
      publication_sequence: number;
    };

export const INSTALL_NOTE =
  'Models, endpoints and prices of built-in providers are replaced, including changes you made to them. ' +
  'Base URLs and API key settings stay as they are. New providers are added disabled. ' +
  "Keep local prices in a Surface's declared price or cost tracking override, and your own providers on the Custom tab.";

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
  const notes = [
    response.skipped.length > 0
      ? `Skipped because a custom provider uses the same id: ${response.skipped.join(', ')}.`
      : '',
    response.refused.length > 0
      ? `Left out because the base URL did not pass the public-address check: ${response.refused.join(', ')}.`
      : '',
  ];
  return [refreshed, ...notes].filter(Boolean).join(' ');
};
