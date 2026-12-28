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
  automationInstances: (organizationId: string) =>
    `/automations/instances/${encodeURIComponent(organizationId)}`,
  automationSchedules: (organizationId: string) =>
    `/automations/schedules/${encodeURIComponent(organizationId)}`,
} as const;
