/**
 * tRPC router for incidents and evaluation results.
 */
import { z } from "zod";
import { publicProcedure, router } from "../trpc";

export const incidentsRouter = router({
  /** List recent incidents, newest first. */
  list: publicProcedure
    .input(z.object({ limit: z.number().default(50), pipeline: z.string().optional() }))
    .query(async ({ input }) => {
      // return await prisma.incident.findMany({
      //   where: input.pipeline ? { pipeline: input.pipeline } : undefined,
      //   orderBy: { createdAt: "desc" },
      //   take: input.limit,
      //   include: { proposedActions: true },
      // });
      return [];
    }),

  /** Get the latest evaluation summary from results/summary.json */
  evalSummary: publicProcedure.query(async () => {
    try {
      const fs = await import("fs/promises");
      const path = await import("path");
      const summaryPath = path.join(process.cwd(), "..", "results", "summary.json");
      const raw = await fs.readFile(summaryPath, "utf-8");
      return JSON.parse(raw);
    } catch {
      return null;
    }
  }),
});
