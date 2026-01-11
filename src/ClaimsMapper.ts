/**
 * ClaimsMapper - Token Claims Extraction and Transformation
 * 
 * Maps JWT claims to application-specific user context.
 * Handles claim normalization across different identity providers.
 */

import { DecodedToken } from './TokenVerifier';

/**
 * Normalized user context extracted from token claims
 */
export interface UserContext {
  /** User ID */
  userId: string;
  /** Organization/tenant ID */
  organizationId: string | null;
  /** User's email (if available) */
  email: string | null;
  /** User's display name */
  displayName: string | null;
  /** Normalized roles */
  roles: string[];
  /** Normalized permissions */
  permissions: string[];
  /** Raw token for downstream calls */
  rawToken: string;
}

/**
 * Known claim names from various identity providers
 */
const CLAIM_MAPPINGS = {
  userId: ['sub', 'user_id', 'uid'],
  email: ['email', 'mail', 'email_address'],
  name: ['name', 'display_name', 'full_name', 'preferred_username'],
  orgId: ['orgId', 'org_id', 'organization_id', 'tenant_id', 'tid'],
  roles: ['roles', 'role', 'groups', 'user_roles'],
  permissions: ['permissions', 'scope', 'scopes', 'perms'],
};

/**
 * ClaimsMapper extracts and normalizes claims from decoded JWT tokens.
 * 
 * Supports multiple identity provider claim formats:
 * - Auth0
 * - Okta
 * - Azure AD
 * - Custom ACME tokens
 * 
 * @canonical This is the authoritative claims extraction logic
 */
export class ClaimsMapper {
  /**
   * Map decoded token to UserContext
   */
  mapToUserContext(token: DecodedToken, rawToken: string): UserContext {
    return {
      userId: this.extractUserId(token),
      organizationId: this.extractOrganizationId(token),
      email: this.extractEmail(token),
      displayName: this.extractDisplayName(token),
      roles: this.extractRoles(token),
      permissions: this.extractPermissions(token),
      rawToken,
    };
  }

  /**
   * Extract user ID from token (required claim)
   */
  extractUserId(token: DecodedToken): string {
    for (const key of CLAIM_MAPPINGS.userId) {
      if (token[key] && typeof token[key] === 'string') {
        return token[key] as string;
      }
    }
    throw new Error('No user ID claim found in token');
  }

  /**
   * Extract organization/tenant ID (optional)
   */
  extractOrganizationId(token: DecodedToken): string | null {
    for (const key of CLAIM_MAPPINGS.orgId) {
      if (token[key] && typeof token[key] === 'string') {
        return token[key] as string;
      }
    }
    return null;
  }

  /**
   * Extract email (optional)
   */
  extractEmail(token: DecodedToken): string | null {
    for (const key of CLAIM_MAPPINGS.email) {
      if (token[key] && typeof token[key] === 'string') {
        return token[key] as string;
      }
    }
    return null;
  }

  /**
   * Extract display name (optional)
   */
  extractDisplayName(token: DecodedToken): string | null {
    for (const key of CLAIM_MAPPINGS.name) {
      if (token[key] && typeof token[key] === 'string') {
        return token[key] as string;
      }
    }
    return null;
  }

  /**
   * Extract and normalize roles
   */
  extractRoles(token: DecodedToken): string[] {
    for (const key of CLAIM_MAPPINGS.roles) {
      const value = token[key];
      if (value) {
        return this.normalizeToArray(value);
      }
    }
    return [];
  }

  /**
   * Extract and normalize permissions
   */
  extractPermissions(token: DecodedToken): string[] {
    for (const key of CLAIM_MAPPINGS.permissions) {
      const value = token[key];
      if (value) {
        return this.normalizeToArray(value);
      }
    }
    return [];
  }

  /**
   * Check if user has a specific role
   */
  hasRole(context: UserContext, role: string): boolean {
    return context.roles.includes(role);
  }

  /**
   * Check if user has a specific permission
   */
  hasPermission(context: UserContext, permission: string): boolean {
    return context.permissions.includes(permission);
  }

  /**
   * Check if user belongs to a specific organization
   */
  belongsToOrganization(context: UserContext, orgId: string): boolean {
    return context.organizationId === orgId;
  }

  /**
   * Normalize claim value to string array
   */
  private normalizeToArray(value: unknown): string[] {
    if (Array.isArray(value)) {
      return value.filter((v): v is string => typeof v === 'string');
    }
    if (typeof value === 'string') {
      // Handle space-separated scopes (OAuth2 style)
      return value.split(/[\s,]+/).filter(Boolean);
    }
    return [];
  }
}

/**
 * Singleton claims mapper instance
 */
export const claimsMapper = new ClaimsMapper();
