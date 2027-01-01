import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { api, RoleDefinition } from '../api/client';
import { RolesPage } from './RolesPage';

const adminRole: RoleDefinition = {
  name: 'admin',
  display_name: 'Administrator',
  match_groups: ['LDAPForge-Admins'],
  ui_mode: 'tree',
  capabilities: {
    users: ['read', 'create', 'update', 'delete'],
    groups: ['read', 'create'],
    ous: ['read', 'create'],
    rbac: ['read', 'export'],
  },
  scope: {
    allowed_ous: ['*'],
    allowed_groups: ['*'],
    denied_groups: [],
  },
  fields: {
    users: {
      visible: ['*'],
      editable: ['*'],
    },
  },
};

function renderRolesPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <RolesPage />
    </QueryClientProvider>,
  );
}

describe('RolesPage', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('displays active role matrix and switches between roles.yaml, Helm values.yaml, and ConfigMap exports', async () => {
    const user = userEvent.setup();
    vi.spyOn(api, 'rbacMatrix').mockResolvedValue({
      roles: [adminRole],
      yaml: 'roles:\n  - name: admin\n',
      helm_values_yaml: 'rolesYAML: |\n  roles:\n    - name: admin\n',
      configmap_yaml: 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ldapforge-roles\ndata:\n  roles.yaml: |\n    roles:\n      - name: admin\n',
    });

    renderRolesPage();

    expect(await screen.findByText('Administrator')).toBeInTheDocument();
    expect(screen.getByText('LDAPForge-Admins')).toBeInTheDocument();

    const pre = () => document.querySelector('section pre')?.textContent ?? '';
    expect(pre()).toContain('roles:\n  - name: admin');

    await user.click(screen.getByRole('button', { name: 'Helm values.yaml' }));
    expect(pre()).toContain('rolesYAML: |\n  roles:\n    - name: admin');

    await user.click(screen.getByRole('button', { name: 'Kubernetes ConfigMap' }));
    expect(pre()).toContain('kind: ConfigMap');
    expect(pre()).toContain('    roles:\n      - name: admin');
  });

  it('validates custom roles in builder and shows stateless deploy hint on success or error on failure', async () => {
    const user = userEvent.setup();
    vi.spyOn(api, 'rbacMatrix').mockResolvedValue({
      roles: [adminRole],
      yaml: 'roles:\n  - name: admin\n',
      configmap_yaml: 'apiVersion: v1\nkind: ConfigMap\n',
    });
    const validateSpy = vi
      .spyOn(api, 'rbacValidate')
      .mockResolvedValueOnce({
        valid: true,
        roles: [adminRole],
        yaml: 'roles:\n  - name: admin\n',
        helm_values_yaml: 'rolesYAML: |\n  roles:\n    - name: admin\n',
        configmap_yaml: 'apiVersion: v1\nkind: ConfigMap\n',
      })
      .mockResolvedValueOnce({
        valid: false,
        error: 'role[0]: match_groups must not be empty',
      });

    renderRolesPage();
    await screen.findByText('Administrator');

    await user.click(screen.getByRole('button', { name: 'Visual YAML Builder' }));
    await user.click(screen.getByRole('button', { name: 'Add Role' }));
    expect(screen.getByDisplayValue('Custom Operator')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Validate on Server' }));
    expect(validateSpy).toHaveBeenCalledTimes(1);
    expect(await screen.findByText('Configuration is valid and ready to deploy!')).toBeInTheDocument();
    expect(screen.getByText(/LDAPForge is stateless and loads roles on startup/i)).toBeInTheDocument();

    // Switch to Helm tab after validation and verify server-returned helm_values_yaml is shown.
    await user.click(screen.getByRole('button', { name: 'Helm values.yaml' }));
    expect(document.querySelector('section pre')?.textContent).toContain('rolesYAML: |\n  roles:\n    - name: admin');

    // Second validation returns an error.
    await user.click(screen.getByRole('button', { name: 'Validate on Server' }));
    expect(await screen.findByText('role[0]: match_groups must not be empty')).toBeInTheDocument();
  });

  it('renders multi-DN scope lists on separate lines in the matrix and preserves DN commas in multiline builder textareas', async () => {
    const user = userEvent.setup();
    const multiDNRole: RoleDefinition = {
      ...adminRole,
      name: 'scoped-helpdesk',
      display_name: 'Scoped Helpdesk',
      match_groups: ['CN=Helpdesk,OU=Groups,DC=lab,DC=local', 'CN=Ops,OU=Groups,DC=lab,DC=local'],
      scope: {
        allowed_ous: ['OU=Users,OU=Org,DC=lab,DC=local', 'OU=Groups,OU=Org,DC=lab,DC=local'],
        allowed_groups: ['OU=Groups,OU=Org,DC=lab,DC=local'],
        denied_groups: ['CN=Builtin,DC=lab,DC=local', 'Domain Admins'],
      },
    };
    vi.spyOn(api, 'rbacMatrix').mockResolvedValue({
      roles: [multiDNRole],
      yaml: 'roles:\n  - name: scoped-helpdesk\n',
      configmap_yaml: 'apiVersion: v1\nkind: ConfigMap\n',
    });
    const validateSpy = vi.spyOn(api, 'rbacValidate').mockResolvedValue({
      valid: true,
      roles: [multiDNRole],
      yaml: 'roles:\n  - name: scoped-helpdesk\n',
    });

    renderRolesPage();

    // Active Role Matrix renders each DN on its own line (distinct elements, not comma-joined).
    const match1 = await screen.findByTitle('CN=Helpdesk,OU=Groups,DC=lab,DC=local');
    const match2 = screen.getByTitle('CN=Ops,OU=Groups,DC=lab,DC=local');
    expect(match1.parentElement).not.toBe(match2.parentElement);

    const ou1 = screen.getByTitle('OU=Users,OU=Org,DC=lab,DC=local');
    const ou2 = screen.getAllByTitle('OU=Groups,OU=Org,DC=lab,DC=local')[0];
    expect(ou1.closest('div')).not.toBe(ou2.closest('div'));
    expect(screen.getByTitle('CN=Builtin,DC=lab,DC=local')).toBeInTheDocument();

    // Builder uses newline-delimited textareas so commas inside DNs are never split on edit.
    await user.click(screen.getByRole('button', { name: 'Visual YAML Builder' }));
    const allowedGroupsTextarea = screen.getByDisplayValue('OU=Groups,OU=Org,DC=lab,DC=local') as HTMLTextAreaElement;
    expect(allowedGroupsTextarea.tagName).toBe('TEXTAREA');

    await user.type(allowedGroupsTextarea, '\nOU=Shared,DC=lab,DC=local');
    await user.click(screen.getByRole('button', { name: 'Validate on Server' }));

    expect(validateSpy).toHaveBeenCalledWith({
      roles: [
        expect.objectContaining({
          scope: expect.objectContaining({
            allowed_ous: ['OU=Users,OU=Org,DC=lab,DC=local', 'OU=Groups,OU=Org,DC=lab,DC=local'],
            allowed_groups: ['OU=Groups,OU=Org,DC=lab,DC=local', 'OU=Shared,DC=lab,DC=local'],
            denied_groups: ['CN=Builtin,DC=lab,DC=local', 'Domain Admins'],
          }),
        }),
      ],
    });
  });
});
