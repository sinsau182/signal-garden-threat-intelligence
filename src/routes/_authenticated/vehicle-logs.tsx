import { createFileRoute, Link } from "@tanstack/react-router";
import { Car } from "lucide-react";
import { PageHeader, Panel } from "@/components/vsoc/ui";

export const Route = createFileRoute("/_authenticated/vehicle-logs")({
  head: () => ({
    meta: [
      { title: "Vehicle logs & IDS — vSOC" },
      {
        name: "description",
        content: "Vehicle security logs and intrusion detection events.",
      },
      { property: "og:title", content: "Vehicle logs & IDS — vSOC" },
      { property: "og:description", content: "Vehicle security logs and IDS events." },
    ],
  }),
  component: VehicleLogs,
});

// Placeholder: log and IDS ingestion is not built yet (UNECE R155 7.2.2.4, CRA Annex I.I(2)(l)).
function VehicleLogs() {
  return (
    <>
      <Link to="/products" className="text-xs text-muted-foreground hover:text-primary">
        ← Products & SBOM management
      </Link>
      <PageHeader
        eyebrow="Detection"
        title="Vehicle logs & IDS"
        desc="Security events from vehicles in the field: IDS alerts, ECU security logs and fleet telemetry."
      />
      <Panel>
        <div className="flex flex-col items-center justify-center gap-3 py-16 text-center">
          <Car className="h-8 w-8 text-muted-foreground" />
          <div className="text-sm font-medium">No vehicle logs yet</div>
          <p className="max-w-md text-xs text-muted-foreground">
            Log and IDS event ingestion is not available yet.
          </p>
        </div>
      </Panel>
    </>
  );
}
