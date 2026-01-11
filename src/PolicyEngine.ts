/**
 * PolicyEngine - Permission and Authorization Checks
 * 
 * Provides policy evaluation for authorization decisions.
 * This is the canonical permission primitive implementation.
 * 
 * @canonical This is the source of truth for permission checks
 */

import { UserContext } from './ClaimsMapper';

/**
 * Resource types in the ACME platform
 */
export type ResourceType = 
  | 'invoice'
  | 'payment'
  | 'customer'
  | 'subscription'
  | 'order'
  | 'refund';

/**
 * Actions that can be performed on resources
 */
export type Action = 'create' | 'read' | 'update' | 'delete' | 'list';

/**
 * Permission check request
 */
export interface PermissionRequest {
  /** User context from token */
  user: UserContext;
  /** Type of resource */
  resource: ResourceType;
  /** Action being attempted */
  action: Action;
  /** Specific resource ID (optional) */
  resourceId?: string;
  /** Owner of the resource (for ownership checks) */
  resourceOwnerId?: string;
  /** Organization that owns the resource */
  resourceOrgId?: string;
}

/**
 * Permission check result
 */
export interface PermissionResult {
  allowed: boolean;
  reason?: string;
  matchedPolicy?: string;
}

/**
 * Policy definition
 */
interface Policy {
  name: string;
  roles?: string[];
  permissions?: string[];
  resources: ResourceType[];
  actions: Action[];
  condition?: (request: PermissionRequest) => boolean;
}

/**
 * Built-in policies for common access patterns
 */
const BUILT_IN_POLICIES: Policy[] = [
  {
    name: 'admin-full-access',
    roles: ['admin', 'super_admin'],
    resources: ['invoice', 'payment', 'customer', 'subscription', 'order', 'refund'],
    actions: ['create', 'read', 'update', 'delete', 'list'],
  },
  {
    name: 'billing-manager',
    roles: ['billing_manager', 'finance'],
    resources: ['invoice', 'payment', 'refund'],
    actions: ['create', 'read', 'update', 'list'],
  },
  {
    name: 'customer-service',
    roles: ['customer_service', 'support'],
    resources: ['customer', 'order', 'invoice'],
    actions: ['read', 'list'],
  },
  {
    name: 'read-own-resources',
    permissions: ['read:own'],
    resources: ['invoice', 'payment', 'order', 'subscription'],
    actions: ['read', 'list'],
    condition: (req) => req.resourceOwnerId === req.user.userId,
  },
  {
    name: 'org-member-access',
    permissions: ['org:member'],
    resources: ['invoice', 'customer', 'order'],
    actions: ['read', 'list'],
    condition: (req) => 
      !!req.resourceOrgId && req.user.organizationId === req.resourceOrgId,
  },
];

/**
 * PolicyEngine evaluates authorization policies.
 * 
 * Usage:
 * ```typescript
 * const engine = new PolicyEngine();
 * 
 * const result = engine.checkPermission({
 *   user: userContext,
 *   resource: 'invoice',
 *   action: 'read',
 *   resourceId: 'inv_123'
 * });
 * 
 * if (!result.allowed) {
 *   throw new ForbiddenError(result.reason);
 * }
 * ```
 */
export class PolicyEngine {
  private policies: Policy[];

  constructor(customPolicies: Policy[] = []) {
    this.policies = [...BUILT_IN_POLICIES, ...customPolicies];
  }

  /**
   * Check if a user has permission to perform an action
   */
  checkPermission(request: PermissionRequest): PermissionResult {
    for (const policy of this.policies) {
      if (this.policyMatches(policy, request)) {
        return {
          allowed: true,
          matchedPolicy: policy.name,
        };
      }
    }

    return {
      allowed: false,
      reason: `No policy allows ${request.action} on ${request.resource}`,
    };
  }

  /**
   * Check if user has any of the specified roles
   */
  hasAnyRole(user: UserContext, roles: string[]): boolean {
    return roles.some((role) => user.roles.includes(role));
  }

  /**
   * Check if user has all specified permissions
   */
  hasAllPermissions(user: UserContext, permissions: string[]): boolean {
    return permissions.every((perm) => user.permissions.includes(perm));
  }

  /**
   * Get all allowed actions for a user on a resource type
   */
  getAllowedActions(user: UserContext, resource: ResourceType): Action[] {
    const actions = new Set<Action>();

    for (const policy of this.policies) {
      if (!policy.resources.includes(resource)) continue;

      const roleMatch = policy.roles?.some((r) => user.roles.includes(r));
      const permMatch = policy.permissions?.some((p) => user.permissions.includes(p));

      if (roleMatch || permMatch) {
        policy.actions.forEach((a) => actions.add(a));
      }
    }

    return Array.from(actions);
  }

  /**
   * Check if a policy matches the request
   */
  private policyMatches(policy: Policy, request: PermissionRequest): boolean {
    // Check resource type
    if (!policy.resources.includes(request.resource)) {
      return false;
    }

    // Check action
    if (!policy.actions.includes(request.action)) {
      return false;
    }

    // Check roles
    const roleMatch = policy.roles?.some((role) => 
      request.user.roles.includes(role)
    );

    // Check permissions
    const permMatch = policy.permissions?.some((perm) =>
      request.user.permissions.includes(perm)
    );

    // Must match at least one role or permission
    if (!roleMatch && !permMatch) {
      return false;
    }

    // Check condition if present
    if (policy.condition && !policy.condition(request)) {
      return false;
    }

    return true;
  }
}

/**
 * Default policy engine instance
 */
export const policyEngine = new PolicyEngine();

/**
 * Quick permission check helper
 */
export function checkPermission(
  user: UserContext,
  resource: ResourceType,
  action: Action
): boolean {
  return policyEngine.checkPermission({ user, resource, action }).allowed;
}
