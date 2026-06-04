/**
 * tRPC router for the approval gate UI.
 *
 * The approval gate is enforced at the executor level (service/app/sandbox/executor.py),
 * not here. This router only reads/writes the Postgres table; the executor
 * independently checks status before any sandbox call.
 */
import { z } from "zod";
import { publicProcedure, router } from "../trpc";

// Prisma client import — generated from web/prisma/schema.prisma
// import { PrismaClient } from "@prisma/client";
// const prisma = new PrismaClient();

export const approvalsRouter = router({
  /** List all pending proposed actions for human review. */
  listPending: publicProcedure.query(async () => {
    // return await prisma.proposedAction.findMany({ where: { status: "pending" } });
    return [];  // stub until DB is wired
  }),

  /** Approve a proposed action (sets status = 'approved'). */
  approve: publicProcedure
    .input(z.object({ actionId: z.string().uuid(), reviewedBy: z.string() }))
    .mutation(async ({ input }) => {
      // return await prisma.proposedAction.update({
      //   where: { id: input.actionId },
      //   data: { status: "approved", reviewedBy: input.reviewedBy, reviewedAt: new Date() },
      // });
      return { id: input.actionId, status: "approved" };  // stub
    }),

  /** Reject a proposed action (sets status = 'rejected'). */
  reject: publicProcedure
    .input(z.object({ actionId: z.string().uuid(), reviewedBy: z.string() }))
    .mutation(async ({ input }) => {
      // return await prisma.proposedAction.update({
      //   where: { id: input.actionId },
      //   data: { status: "rejected", reviewedBy: input.reviewedBy, reviewedAt: new Date() },
      // });
      return { id: input.actionId, status: "rejected" };  // stub
    }),
});
