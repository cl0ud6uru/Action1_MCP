#!/usr/bin/env node
import { loadConfig } from "../config.js";
import { Action1Client } from "../action1/client.js";
import { exactGroupName, identifier, policySchema } from "../execution/policy.js";
import { snapshot } from "../execution/snapshot.js";
import { matchingUpdateSchema, patchPolicySchema } from "./policy.js";
import { sanitizeObject } from "../security/redact.js";

// Administrator-only, read-only inspection. Prints disabled candidate policies;
// never alters the tenant, runtime policy or administrator review attestations.
async function main() {
  const [orgArg, nativeArg, chromeArg, edgeArg, groupArg] = process.argv.slice(2);
  const organizationId = identifier.parse(orgArg);
  const ids = [nativeArg, chromeArg, edgeArg].map((v) => identifier.parse(v));
  const group = exactGroupName.parse(groupArg);
  const config = loadConfig();
  const client = new Action1Client({
    baseUrl: config.ACTION1_BASE_URL,
    clientId: config.ACTION1_CLIENT_ID,
    clientSecret: config.ACTION1_CLIENT_SECRET,
    maxRpm: config.ACTION1_MAX_RPM,
  });
  const actions = [];
  const review = [];
  for (let i = 0; i < ids.length; i++) {
    const source = {
      kind: i === 0 ? ("automation" as const) : ("script" as const),
      organizationId,
      sourceId: ids[i]!,
    };
    const definition = await snapshot(client, source);
    if (i === 0) {
      const updates = definition.actions.filter((a) => a.template_id === "deploy_update");
      if (updates.length !== 1) throw new Error("Expected one update action");
      matchingUpdateSchema.parse(updates[0]!.params);
    }
    const name = ["native", "chrome", "edge"][i]!;
    actions.push({
      ...source,
      id: `patch-${name}`,
      name: `Patch jobs: ${name}`,
      definitionHash: definition.definitionHash,
      allowedGroupNames: [group],
      maxEndpoints: 5,
      executionWindowMinutes: 30,
      parameters: {},
    });
    review.push({ name, ...definition });
  }
  const profiles = (["all", "critical"] as const).map((mode) => ({
    id: `patch-${mode}`,
    name: `${mode === "all" ? "All" : "Critical"} updates`,
    mode,
    organizationId,
    allowedGroupNames: [group],
    updateSelection: {
      excludeNames: [],
      excludePackageIds: [],
      requireCatalogApproval: false,
      installDelayDays: 0,
    },
    chromeActionId: "patch-chrome",
    edgeActionId: "patch-edge",
    maxEndpoints: 5,
    executionWindowMinutes: 30,
    scriptsReviewedNoRebootOrExcludedProducts: false,
    browserProcessClosureApproved: false,
  }));
  process.stdout.write(
    JSON.stringify(
      sanitizeObject({
        executionPolicy: policySchema.parse({ version: 1, enabled: false, actions }),
        patchPolicy: patchPolicySchema.parse({ version: 1, enabled: false, profiles }),
        review,
        notes: [
          "Review scripts, hashes and group scope before enabling. Browser scripts may close applications and fetch newer releases.",
          "Patch jobs copy only the deploy-update selection rules; preparatory script steps in the source automation are not run.",
          "Use a separate read-only inspection credential or stop other users of this credential to preserve the shared API rate budget.",
        ],
      }),
      null,
      2,
    ) + "\n",
  );
}
main().catch(() => {
  process.stderr.write(
    "Patch inspection failed. Usage: npm run patch:inspect -- ORGANIZATION_ID AUTOMATION_ID CHROME_SCRIPT_ID EDGE_SCRIPT_ID EXACT_GROUP_NAME. Check source permissions and supported fields.\n",
  );
  process.exitCode = 1;
});
