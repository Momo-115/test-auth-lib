# @acme/auth-lib

Shared authentication and authorization utilities for ACME services.

## Overview
This repository contains reusable building blocks for validating requests and enforcing access control across services.

## What lives here (high level)
- Token validation helpers
- Request-to-user-context extraction utilities
- Authorization helpers for checking whether an action is allowed on a resource

## Design notes
- Services should reuse these utilities instead of re-implementing auth logic.
- Keep auth primitives framework-agnostic so they can be used in different services.
- Authorization should be expressed consistently (resource + action style checks).

## Configuration
Runtime behavior is configurable (e.g., token validation settings) through service configuration.
