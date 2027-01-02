import { describe, it, expect } from 'vitest';
import { isADScopeNestingAllowed, isEligiblePrimaryGroup } from './groups';

describe('AD group helpers', () => {
  it('enforces Active Directory native-mode scope nesting rules', () => {
    expect(isADScopeNestingAllowed('global', 'global')).toBe(true);
    expect(isADScopeNestingAllowed('global', 'universal')).toBe(false);
    expect(isADScopeNestingAllowed('global', 'domain_local')).toBe(false);
    expect(isADScopeNestingAllowed('global', 'builtin_local')).toBe(false);

    expect(isADScopeNestingAllowed('universal', 'global')).toBe(true);
    expect(isADScopeNestingAllowed('universal', 'universal')).toBe(true);
    expect(isADScopeNestingAllowed('universal', 'domain_local')).toBe(false);

    expect(isADScopeNestingAllowed('domain_local', 'global')).toBe(true);
    expect(isADScopeNestingAllowed('domain_local', 'universal')).toBe(true);
    expect(isADScopeNestingAllowed('domain_local', 'domain_local')).toBe(true);
    expect(isADScopeNestingAllowed('domain_local', 'builtin_local')).toBe(false);

    expect(isADScopeNestingAllowed('builtin_local', 'global')).toBe(true);
    expect(isADScopeNestingAllowed('builtin_local', 'universal')).toBe(true);
    expect(isADScopeNestingAllowed('builtin_local', 'domain_local')).toBe(false);
  });

  it('restricts primaryGroupID eligibility to Global and Universal Security groups', () => {
    expect(isEligiblePrimaryGroup({ group_category: 'security', group_scope: 'global' })).toBe(true);
    expect(isEligiblePrimaryGroup({ group_category: 'security', group_scope: 'universal' })).toBe(true);
    expect(isEligiblePrimaryGroup({ group_category: 'security', group_scope: 'domain_local' })).toBe(false);
    expect(isEligiblePrimaryGroup({ group_category: 'security', group_scope: 'builtin_local' })).toBe(false);
    expect(isEligiblePrimaryGroup({ group_category: 'distribution', group_scope: 'global' })).toBe(false);
    expect(isEligiblePrimaryGroup({ group_category: 'distribution', group_scope: 'universal' })).toBe(false);
  });
});
