// Type-only bridge to the server's canonical types — vite never bundles server code.
export type { AutomationRun, Endpoint, MissingUpdate, ToolEnvelope } from "../../src/types";
export type {
  CriticalUpdateAggregate,
  EndpointReportStatus,
  EndpointUpdateDetail,
} from "../../src/services/groupCriticalUpdates";
