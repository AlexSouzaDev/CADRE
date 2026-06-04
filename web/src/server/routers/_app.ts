import { router } from "../trpc";
import { approvalsRouter } from "./approvals";
import { incidentsRouter } from "./incidents";

export const appRouter = router({
  approvals: approvalsRouter,
  incidents: incidentsRouter,
});

export type AppRouter = typeof appRouter;
