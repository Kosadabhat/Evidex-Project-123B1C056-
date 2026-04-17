import { describe, expect, it } from 'vitest';
import { getDashboardPathForRole } from './getUserRole';

describe('getDashboardPathForRole', () => {
  it('returns admin dashboard route', () => {
    expect(getDashboardPathForRole('admin')).toBe('/admin-dashboard');
  });

  it('returns investigator dashboard route', () => {
    expect(getDashboardPathForRole('investigator')).toBe('/investigator-dashboard');
  });

  it('returns auditor dashboard route', () => {
    expect(getDashboardPathForRole('auditor')).toBe('/auditor-dashboard');
  });

  it('returns compliance dashboard route', () => {
    expect(getDashboardPathForRole('compliance_officer')).toBe('/compliance-dashboard');
  });

  it('falls back to generic dashboard route', () => {
    expect(getDashboardPathForRole(null)).toBe('/dashboard');
  });
});
