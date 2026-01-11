/**
 * @acme/auth-lib
 * 
 * Shared authentication and authorization library for ACME services.
 * 
 * This library provides:
 * - JWT token verification (TokenVerifier)
 * - Claims extraction and mapping (ClaimsMapper)
 * - Policy-based authorization (PolicyEngine)
 */

export * from './TokenVerifier';
export * from './ClaimsMapper';
export * from './PolicyEngine';
