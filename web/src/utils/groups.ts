/**
 * Checks Active Directory native-mode nesting rules between a parent group scope and a child group scope.
 */
export function isADScopeNestingAllowed(parentScope?: string, childScope?: string): boolean {
  if (!parentScope || !childScope) return true;
  if (childScope === 'builtin_local') return false;
  switch (parentScope) {
    case 'global':
      return childScope === 'global';
    case 'universal':
    case 'builtin_local':
      return childScope === 'global' || childScope === 'universal';
    case 'domain_local':
      return childScope === 'global' || childScope === 'universal' || childScope === 'domain_local';
    default:
      return true;
  }
}

/**
 * Reports whether an AD group can be assigned as a user's primaryGroupID
 * (must be a Global or Universal Security group).
 */
export function isEligiblePrimaryGroup(group: {
  group_category?: string;
  group_scope?: string;
}): boolean {
  return (
    group.group_category === 'security' &&
    (group.group_scope === 'global' || group.group_scope === 'universal')
  );
}
