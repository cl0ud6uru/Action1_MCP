export const action1Paths = {
  token: "/oauth2/token",
  organizations: "/organizations",
  managedEndpoints: (organizationId: string) =>
    `/endpoints/managed/${encodeURIComponent(organizationId)}`,
  managedEndpoint: (organizationId: string, endpointId: string) =>
    `/endpoints/managed/${encodeURIComponent(organizationId)}/${encodeURIComponent(endpointId)}`,
  endpointMissingUpdates: (organizationId: string, endpointId: string) =>
    `/endpoints/managed/${encodeURIComponent(organizationId)}/${encodeURIComponent(
      endpointId,
    )}/missing-updates`,
  updates: (organizationId: string) => `/updates/${encodeURIComponent(organizationId)}`,
  users: "/users",
  auditEvents: "/audit/events",
  auditEvent: (eventId: string) => `/audit/events/${encodeURIComponent(eventId)}`,
  reports: "/reports/all",
  reportData: (organizationId: string, reportId: string) =>
    `/reportdata/${encodeURIComponent(organizationId)}/${encodeURIComponent(reportId)}/data`,
  automationSchedules: (organizationId: string) =>
    `/automations/schedules/${encodeURIComponent(organizationId)}`,
} as const;

export const automationHistoryCandidatePaths = [
  "/automations/instances/{organization_id}",
  "/automations/history/{organization_id}",
  "/automations/executions/{organization_id}",
  "/automations/sessions/{organization_id}",
  "/automation-history/{organization_id}",
] as const;
