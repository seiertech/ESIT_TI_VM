/**
 * ESIT HTTP Client
 * Shared HTTP fetching with retry, rate limiting, and error isolation.
 */

import axios, { AxiosRequestConfig, AxiosResponse } from 'axios';
import { createLogger } from './logger.js';

const log = createLogger('http');

export interface HttpOptions {
  url: string;
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  params?: Record<string, string | number>;
  data?: unknown;
  timeout?: number;
  retries?: number;
  retryDelay?: number;
}

const DEFAULT_TIMEOUT = 30_000; // 30s
const DEFAULT_RETRIES = 3;
const DEFAULT_RETRY_DELAY = 2_000; // 2s

async function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Fetch a URL with retry logic and graceful failure.
 */
export async function httpFetch<T = unknown>(options: HttpOptions): Promise<T> {
  const {
    url,
    method = 'GET',
    headers = {},
    params,
    data,
    timeout = DEFAULT_TIMEOUT,
    retries = DEFAULT_RETRIES,
    retryDelay = DEFAULT_RETRY_DELAY,
  } = options;

  const config: AxiosRequestConfig = {
    url,
    method,
    headers: {
      'User-Agent': 'ESIT-VulnThreatIntel/0.1.0',
      'Accept': 'application/json',
      ...headers,
    },
    params,
    data,
    timeout,
    responseType: 'json',
  };

  let lastError: Error | undefined;

  for (let attempt = 1; attempt <= retries; attempt++) {
    try {
      log.debug(`Fetching ${url} (attempt ${attempt}/${retries})`);
      const response: AxiosResponse<T> = await axios(config);
      return response.data;
    } catch (error: unknown) {
      lastError = error instanceof Error ? error : new Error(String(error));

      if (axios.isAxiosError(error)) {
        const status = error.response?.status;
        // Don't retry on client errors (except 429)
        if (status && status >= 400 && status < 500 && status !== 429) {
          throw new Error(`HTTP ${status} from ${url}: ${error.message}`);
        }
        // Rate limited — wait longer
        if (status === 429) {
          const retryAfter = parseInt(error.response?.headers?.['retry-after'] || '60', 10);
          log.warn(`Rate limited by ${url}, waiting ${retryAfter}s`);
          await sleep(retryAfter * 1000);
          continue;
        }
      }

      if (attempt < retries) {
        const delay = retryDelay * attempt;
        log.warn(`Attempt ${attempt} failed for ${url}, retrying in ${delay}ms`, { error: lastError.message });
        await sleep(delay);
      }
    }
  }

  throw lastError || new Error(`Failed to fetch ${url} after ${retries} attempts`);
}

/**
 * Fetch raw text content (for CSV, plain lists, etc.)
 */
export async function httpFetchText(options: HttpOptions): Promise<string> {
  const {
    url,
    method = 'GET',
    headers = {},
    params,
    timeout = DEFAULT_TIMEOUT,
    retries = DEFAULT_RETRIES,
    retryDelay = DEFAULT_RETRY_DELAY,
  } = options;

  const config: AxiosRequestConfig = {
    url,
    method,
    headers: {
      'User-Agent': 'ESIT-VulnThreatIntel/0.1.0',
      ...headers,
    },
    params,
    timeout,
    responseType: 'text',
  };

  let lastError: Error | undefined;

  for (let attempt = 1; attempt <= retries; attempt++) {
    try {
      const response = await axios(config);
      return response.data as string;
    } catch (error: unknown) {
      lastError = error instanceof Error ? error : new Error(String(error));
      if (attempt < retries) {
        await sleep(retryDelay * attempt);
      }
    }
  }

  throw lastError || new Error(`Failed to fetch text from ${url}`);
}

/**
 * Fetch binary/buffer content (for gzipped files)
 */
export async function httpFetchBuffer(options: HttpOptions): Promise<Buffer> {
  const {
    url,
    headers = {},
    timeout = DEFAULT_TIMEOUT,
    retries = DEFAULT_RETRIES,
    retryDelay = DEFAULT_RETRY_DELAY,
  } = options;

  const config: AxiosRequestConfig = {
    url,
    method: 'GET',
    headers: {
      'User-Agent': 'ESIT-VulnThreatIntel/0.1.0',
      ...headers,
    },
    timeout,
    responseType: 'arraybuffer',
  };

  let lastError: Error | undefined;

  for (let attempt = 1; attempt <= retries; attempt++) {
    try {
      const response = await axios(config);
      return Buffer.from(response.data);
    } catch (error: unknown) {
      lastError = error instanceof Error ? error : new Error(String(error));
      if (attempt < retries) {
        await sleep(retryDelay * attempt);
      }
    }
  }

  throw lastError || new Error(`Failed to fetch buffer from ${url}`);
}
