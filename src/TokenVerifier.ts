/**
 * TokenVerifier - JWT Token Validation
 * 
 * This is the canonical implementation for JWT verification across ACME services.
 * All services should use this rather than implementing their own JWT handling.
 * 
 * @canonical This is the single source of truth for token validation
 */

import * as jwt from 'jsonwebtoken';

/**
 * Configuration for token verification
 */
export interface TokenVerifierConfig {
  /** JWT signing secret or public key */
  secret: string;
  /** Expected issuer (iss claim) */
  issuer: string;
  /** Expected audience (aud claim) */
  audience: string;
  /** Clock tolerance in seconds for expiry checks */
  clockTolerance?: number;
}

/**
 * Decoded token payload
 */
export interface DecodedToken {
  /** Subject (user ID) */
  sub: string;
  /** Issuer */
  iss: string;
  /** Audience */
  aud: string;
  /** Expiration timestamp */
  exp: number;
  /** Issued at timestamp */
  iat: number;
  /** User's roles */
  roles?: string[];
  /** User's permissions */
  permissions?: string[];
  /** Organization/tenant ID */
  orgId?: string;
  /** Additional custom claims */
  [key: string]: unknown;
}

/**
 * Result of token verification
 */
export interface VerificationResult {
  valid: boolean;
  token?: DecodedToken;
  error?: string;
}

/**
 * TokenVerifier handles JWT validation and decoding.
 * 
 * Usage:
 * ```typescript
 * const verifier = new TokenVerifier({
 *   secret: process.env.JWT_SECRET,
 *   issuer: 'acme-auth',
 *   audience: 'acme-api'
 * });
 * 
 * const result = verifier.verify(bearerToken);
 * if (result.valid) {
 *   console.log(result.token.sub); // user ID
 * }
 * ```
 */
export class TokenVerifier {
  private config: Required<TokenVerifierConfig>;

  constructor(config: TokenVerifierConfig) {
    this.config = {
      ...config,
      clockTolerance: config.clockTolerance ?? 30,
    };
  }

  /**
   * Verify a JWT token
   * 
   * @param token - The JWT string (with or without "Bearer " prefix)
   * @returns Verification result with decoded token if valid
   */
  verify(token: string): VerificationResult {
    try {
      // Strip Bearer prefix if present
      const tokenString = token.startsWith('Bearer ')
        ? token.slice(7)
        : token;

      const decoded = jwt.verify(tokenString, this.config.secret, {
        issuer: this.config.issuer,
        audience: this.config.audience,
        clockTolerance: this.config.clockTolerance,
      }) as DecodedToken;

      return {
        valid: true,
        token: decoded,
      };
    } catch (error) {
      return {
        valid: false,
        error: error instanceof Error ? error.message : 'Token verification failed',
      };
    }
  }

  /**
   * Decode token without verification (use with caution)
   */
  decode(token: string): DecodedToken | null {
    const tokenString = token.startsWith('Bearer ')
      ? token.slice(7)
      : token;

    const decoded = jwt.decode(tokenString);
    return decoded as DecodedToken | null;
  }

  /**
   * Check if a token is expired
   */
  isExpired(token: string): boolean {
    const decoded = this.decode(token);
    if (!decoded?.exp) return true;
    
    const now = Math.floor(Date.now() / 1000);
    return decoded.exp < now;
  }

  /**
   * Extract user ID from token (without full verification)
   */
  extractUserId(token: string): string | null {
    const decoded = this.decode(token);
    return decoded?.sub ?? null;
  }
}

/**
 * Create a pre-configured TokenVerifier from environment variables
 */
export function createTokenVerifier(): TokenVerifier {
  return new TokenVerifier({
    secret: process.env.JWT_SECRET || 'development-secret',
    issuer: process.env.JWT_ISSUER || 'acme-auth',
    audience: process.env.JWT_AUDIENCE || 'acme-api',
  });
}
