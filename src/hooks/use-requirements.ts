import { useMemo } from "react";
import { queryOptions, useQuery } from "@tanstack/react-query";
import { applyAssessments, REQUIREMENTS } from "@/lib/compliance";
import { listAssessments } from "@/lib/compliance.functions";

export const assessmentsQuery = queryOptions({
  queryKey: ["compliance-assessments"],
  queryFn: () => listAssessments(),
  staleTime: 60_000,
});

/** The requirement catalog with stored assessments applied over the defaults. */
export function useRequirements() {
  const query = useQuery(assessmentsQuery);
  const reqs = useMemo(
    () => applyAssessments(REQUIREMENTS, query.data?.assessments ?? []),
    [query.data],
  );
  return { reqs, query };
}
