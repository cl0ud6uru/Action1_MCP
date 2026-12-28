export interface Action1TokenResponse {
  access_token: string;
  refresh_token?: string;
  expires_in: number;
  token_type: string;
}

export interface PageEnvelope<T> {
  items?: T[];
  data?: T[];
  results?: T[];
  endpoints?: T[];
  organizations?: T[];
  updates?: T[];
  next_page?: string | null;
  nextPage?: string | null;
  from?: number;
  limit?: number;
  total?: number;
}

export interface Action1ClientOptions {
  baseUrl: string;
  clientId: string;
  clientSecret: string;
  maxRpm: number;
  longRateLimitRetry?: boolean;
  fetchFn?: typeof fetch;
  sleepFn?: (ms: number) => Promise<void>;
  nowFn?: () => number;
}
