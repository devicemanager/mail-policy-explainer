// Shared options type used across all test functions
import { DohProvider } from './doh.js';

export interface CheckOptions {
  provider?: DohProvider;
  disableDnssec?: boolean;
}
